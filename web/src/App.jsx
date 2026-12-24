import React, { lazy, Suspense, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import RemediationPanel from "./RemediationPanel.js";
import { FEATURES } from "./features.js";
import ProjectAgentPanel from "./ProjectAgentPanel.jsx";
import { assessAndroidModuleImpact } from "./android-impact.js";
import { readAndroidScanConfig, writeAndroidScanConfig } from "./android-scan-config.js";
import { mergeDynamicResults, plannedDynamicResults, dynamicPlanResults, dynamicRunnableFindings } from "./dynamic-results.js";
import { shouldAutoInstallReviewDevice } from "./device-auto-install.js";
import { formatExfiltratedInfo, exfilCaptureKind, exfilPanelLabel, exfilPanelNote } from "./exfil-display.js";
import { binderReplyReturnedData } from "./binder-reply.js";
import { splitVaultMarkers } from "./vault-marker.js";
import { formatNetworkExchanges } from "./network-traffic.js";
import { resolveReviewAiDisplay } from "./ai-display.js";
import { modelsForProvider } from "./ai-models.js";
import { sortVaultEntriesBySec, vaultAccount, vaultSecCode } from "./vault-entries.js";
import { attackStepCopyText } from "./attack-step-copy.js";
import { cycleThemePreference } from "./floating-geometry.js";
import { tabsNeedCollapse } from "./responsive-tabs.js";
import DeviceWorkspace from "./features/DeviceWorkspace.jsx";
import InteractiveTerminal from "./features/InteractiveTerminal.jsx";
import DeviceScreenControls from "./features/DeviceScreenControls.jsx";
import { SettingsPage } from "./SettingsPage.jsx";

const RequestMapPanel = lazy(() => import("./RequestMap.jsx"));
const UrlInventoryPanel = lazy(() => import("./RequestMap.jsx").then((module) => ({ default: module.UrlInventoryPanel })));
const AttackPathGraph = lazy(() => import("./AttackPathGraph.jsx"));
const HelpPageLazy = lazy(() => import("./HelpPage.jsx"));
const LibraryPageLazy = lazy(() => import("./LibraryPage.jsx"));
import {
  LIMITS,
  apkFileUrl,
  apkManifestUrl,
  decodeApk,
  getApkDecodedFile,
  getApkDecodedTree,
  getApkEntry,
  getApkManifest,
  getApkPseudoMapping,
  generateApkPseudoMapping,
  getApkTree,
  getIosEntry,
  getIosInfo,
  getIosTree,
  iosFileUrl,
  bundleUrl,
  cancelReview,
  cancelVerification,
  collectDroppedItems,
  filesFromInput,
  addProjectMember,
  deleteProject,
  dynamicEvidenceUrl,
  getDynamicRunner,
  findingsUrl,
  patchesUrl,
  pauseReview,
  pocsUrl,
  startVerification,
  listReviews,
  runAndroidScan,
  getAndroidScanPlan,
  getAndroidScanCredentials,
  saveAndroidScanCredentials,
  revealAndroidScanCredentials,
  deleteAndroidScanCredentialAccount,
  listAndroidHelpers,
  buildAndroidHelper,
  runAndroidHelper,
  deleteAndroidHelper,
  deleteAndroidHelpers,
  androidHelperDownloadUrl,
  pauseAndroidScan,
  resumeAndroidScan,
  approveAndroidScan,
  cancelAndroidScan,
  restartAndroidScan,
  getAndroidDeviceStatus,
  startAndroidDevice,
  stopAndroidDevice,
  sendAndroidDeviceInput,
  getAndroidDeviceScreenshot,
  androidDeviceFileUrl,
  installAndroidDeviceApp,
  uploadAndroidDeviceApk,
  cleanAndroidDevice,
  runAndroidDeviceAdb,
  getAndroidDeviceMitmLog,
  pullAndroidDeviceFile,
  getAndroidProxyFlows,
  replayAndroidProxy,
  getWebProxyStatus,
  startWebProxy,
  stopWebProxy,
  getWebProxyFlows,
  clearWebProxyFlows,
  replayWebProxy,
  webProxyCaUrl,
  rootAndroidDevice,
  unrootAndroidDevice,
  runAndroidDeviceExec,
  getReviewActivity,
  addReviewActivity,
  clearReviewActivity,
  getAndroidDeviceTools,
  setAndroidDeviceProxy,
  installAndroidDeviceCa,
  uploadAndroidDeviceCa,
  setAndroidDeviceFrida,
  listAndroidDeviceFridaScripts,
  uploadAndroidDeviceFridaScript,
  startAndroidDeviceFridaChain,
  stopAndroidDeviceFridaChain,
  getAndroidComponents,
  launchAndroidComponent,
  fuzzAndroidComponents,
  unpinAndroidDevice,
  stopAndroidUnpin,
  getAndroidUnpinLog,
  getAdminProjects,
  getAdminUsers,
  getAuth,
  getBranding,
  getDashboard,
  unrootPlaygroundDevice,
  rootPlaygroundDevice,
  runPlaygroundAdb,
  runPlaygroundExec,
  pullPlaygroundFile,
  playgroundFileUrl,
  getPlaygroundActivity,
  addPlaygroundActivity,
  clearPlaygroundActivity,
  runPlaygroundScan,
  getPlaygroundScan,
  cancelPlaygroundScan,
  getPlaygroundTools,
  setPlaygroundProxy,
  installPlaygroundCa,
  uploadPlaygroundCa,
  setPlaygroundFrida,
  listPlaygroundFridaScripts,
  uploadPlaygroundFridaScript,
  startPlaygroundFridaChain,
  stopPlaygroundFridaChain,
  uninstallPlaygroundDevice,
  getPlaygroundComponents,
  selectPlaygroundPackage,
  launchPlaygroundComponent,
  fuzzPlaygroundComponents,
  unpinPlaygroundDevice,
  stopPlaygroundUnpin,
  getPlaygroundUnpinLog,
  sendPlaygroundInput,
  getPlaygroundScreenshot,
  uploadPlaygroundApk,
  restartPlaygroundDevice,
  deletePlaygroundDevice,
  stopPlaygroundDevice,
  startPlaygroundDevice,
  getPlaygroundDevice,
  createPlaygroundDevice,
  listPlaygroundDevices,
  getAndroidRunnerDevice,
  getAndroidRunnerPool,
  getAndroidExternalDevices,
  saveAndroidExternalDevices,
  controlAndroidRunnerPool,
  resetAndroidRunnerDevice,
  startAndroidRunnerDevice,
  stopAndroidRunnerDevice,
  sendAndroidRunnerInput,
  getAndroidRunnerScreenshot,
  restartAndroidHost,
  startAndroidHost,
  stopAndroidHost,
  startWebRunnerHost,
  stopWebRunnerHost,
  restartWebRunnerHost,
  getRunnerLogs,
  getVault,
  addVaultEntry,
  getWebScan,
  startWebScan,
  pauseWebScan,
  resumeWebScan,
  cancelWebScan,
  restartWebScan,
  deleteAndroidScan,
  deleteDynamicVerification,
  deleteWebScan,
  getRunHistory,
  getRunHistoryRun,
  deleteRunHistoryRun,
  clearRunHistory,
  revealVaultEntry,
  deleteVaultEntry,
  clearVault,
  cleanupVault,
  vaultDownloadUrl,
  deleteReview,
  getAttackPaths,
  generateAttackPaths,
  getAttackPathRun,
  runAttackPath,
  stopAttackPath,
  pauseAttackPath,
  resumeAttackPath,
  restartAttackPath,
  completeAttackPathManual,
  getFindings,
  getValueAudit,
  runFrameworkAction,
  frameworkArtifactUrl,
  getFindingFeedback,
  saveFindingFeedback,
  getFeedbackSummary,
  getFeedbackSuppressions,
  getProjects,
  listSchedules,
  createSchedule,
  updateSchedule,
  removeSchedule,
  runScheduleNow,
  checkScheduleNow,
  listScheduleSources,
  listScheduleProjects,
  getReview,
  getReviewVersions,
  getScanRules,
  getSettings,
  login,
  logout as logoutApi,
  deleteFindingScreenshot,
  editFinding,
  findingEvidenceUrl,
  sourceViewerUrl,
  markFindingFalsePositive,
  markFindingsFalsePositive,
  uploadFindingScreenshots,
  reportUrl,
  rerunReview,
  restartReview,
  resumeReview,
  setupAdmin,
  startScan,
  updateReviewContext,
  updateReviewMetadata,
  updateProjectSettings,
  uploadReview,
} from "./api.js";

const PACKAGE_ARCHIVE_RE = /\.(zip|apk|aab|apks|xapk|apkm|ipa)$/i;
const PACKAGE_ACCEPT = ".zip,.apk,.aab,.apks,.xapk,.apkm,.ipa,application/zip,application/vnd.android.package-archive,application/octet-stream";

const NOTIFICATION_STORAGE_KEY = "helioscan.notifications.v1";
const NOTIFICATION_LIMIT = 60;
let notificationSeq = 0;

function loadNotifications() {
  if (typeof window === "undefined") return [];
  try {
    const parsed = JSON.parse(window.localStorage.getItem(NOTIFICATION_STORAGE_KEY) || "[]");
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item) => item && item.id && (item.message || item.title))
      // Migration: the early scan notice used a generic "Done" title.
      .filter((item) => !(item.title === "Done" && /^Scan started/i.test(item.message || "")))
      .slice(0, NOTIFICATION_LIMIT);
  } catch {
    return [];
  }
}

let notificationItems = loadNotifications();
const notificationListeners = new Set();

function commitNotifications(next) {
  notificationItems = next.slice(0, NOTIFICATION_LIMIT);
  try {
    window.localStorage.setItem(NOTIFICATION_STORAGE_KEY, JSON.stringify(notificationItems));
  } catch {
    // Keep the in-memory list when storage is unavailable.
  }
  for (const listener of notificationListeners) listener();
}

export function reviewNotificationContext(review) {
  if (!review) return {};
  return {
    projectId: review.project_id || null,
    projectName: review.project || review.project_name || null,
    reviewId: review.id || null,
    reviewName: review.app_name || review.project || review.filename || review.id || null,
    filename: review.filename || null,
    scanSpeed: review.scan_speed_label || review.scan_speed || null,
    provider: review.review_provider || null,
    model: review.review_model || null,
  };
}

export function pushNotification({
  level = "info",
  title = "",
  message = "",
  key = "",
  detail = "",
  projectId = null,
  projectName = null,
  reviewId = null,
  reviewName = null,
  filename = null,
  scanSpeed = null,
  provider = null,
  model = null,
  actionLabel = null,
  tab = null,
} = {}) {
  const text = String(message || "").trim();
  if (!text && !title) return;
  const dedupeKey = key || `${level}:${title}:${text}`;
  const duplicate = notificationItems.find((item) => item.key === dedupeKey);
  if (duplicate) return;
  const item = {
    id: `n-${Date.now()}-${notificationSeq++}`,
    key: dedupeKey,
    level: ["error", "warn", "success", "info"].includes(level) ? level : "info",
    title: String(title || level),
    message: text,
    detail: String(detail || "").trim(),
    projectId: projectId ? String(projectId) : null,
    projectName: projectName ? String(projectName) : null,
    reviewId: reviewId ? String(reviewId) : null,
    reviewName: reviewName ? String(reviewName) : null,
    filename: filename ? String(filename) : null,
    scanSpeed: scanSpeed ? String(scanSpeed) : null,
    provider: provider ? String(provider) : null,
    model: model ? String(model) : null,
    actionLabel: actionLabel ? String(actionLabel) : null,
    tab: tab ? String(tab) : null,
    ts: new Date().toISOString(),
    read: false,
  };
  commitNotifications([item, ...notificationItems]);
}

export function markNotificationRead(id) {
  commitNotifications(notificationItems.map((item) => (item.id === id ? { ...item, read: true } : item)));
}

export function markAllNotificationsRead() {
  commitNotifications(notificationItems.map((item) => ({ ...item, read: true })));
}

export function dismissNotification(id) {
  commitNotifications(notificationItems.filter((item) => item.id !== id));
}

export function clearNotifications() {
  commitNotifications([]);
}

function useNotifications() {
  const [items, setItems] = useState(notificationItems);
  useEffect(() => {
    const listener = () => setItems(notificationItems);
    notificationListeners.add(listener);
    listener();
    return () => notificationListeners.delete(listener);
  }, []);
  return items;
}

function NotificationBell({ onOpenReview = null, onOpenProject = null }) {
  const items = useNotifications();
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState(null);
  const wrapperRef = useRef(null);
  const unread = items.filter((item) => !item.read).length;

  useEffect(() => {
    if (!open) return undefined;
    const closeOnOutside = (event) => {
      if (!wrapperRef.current?.contains(event.target)) setOpen(false);
    };
    const closeOnEscape = (event) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", closeOnOutside);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("mousedown", closeOnOutside);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [open]);

  useEffect(() => {
    if (!selected) return undefined;
    const closeOnEscape = (event) => {
      if (event.key === "Escape") setSelected(null);
    };
    document.addEventListener("keydown", closeOnEscape);
    return () => document.removeEventListener("keydown", closeOnEscape);
  }, [selected]);

  return (
    <div className="notif" ref={wrapperRef}>
      <button
        type="button"
        className={`ghost compact notif-bell${unread ? " has-unread" : ""}`}
        aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}
        aria-expanded={open}
        title={unread ? `${unread} unread notification${unread === 1 ? "" : "s"}` : "Notifications"}
        onClick={() => setOpen((value) => !value)}
      >
        <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
          <path d="M13.73 21a2 2 0 0 1-3.46 0" />
        </svg>
        {unread > 0 && <span className="notif-count">{unread > 99 ? "99+" : unread}</span>}
      </button>
      {open && (
        <div className="notif-panel" role="dialog" aria-label="Notifications">
          <div className="notif-head">
            <strong>Notifications</strong>
            <div>
              <button type="button" className="ghost compact" onClick={markAllNotificationsRead} disabled={!unread}>
                Mark all read
              </button>
              <button type="button" className="ghost compact" onClick={clearNotifications} disabled={!items.length}>
                Clear
              </button>
            </div>
          </div>
          {!items.length ? (
            <div className="notif-empty">You are all caught up.</div>
          ) : (
            <ul className="notif-list">
              {items.map((item) => (
                <li key={item.id} className={`notif-item ${item.level}${item.read ? " read" : ""}`}>
                  <button
                    type="button"
                    className="notif-body"
                    onClick={() => {
                      markNotificationRead(item.id);
                      setOpen(false);
                      setSelected(item);
                    }}
                    title="Open notification"
                  >
                    <span className="notif-dot" aria-hidden="true" />
                    <span>
                      <strong>{item.title}</strong>
                      {item.message && <small><VaultMarked text={item.message} /></small>}
                      <em>{new Date(item.ts).toLocaleString()}</em>
                    </span>
                  </button>
                  <button
                    type="button"
                    className="notif-dismiss"
                    aria-label="Dismiss notification"
                    onClick={() => dismissNotification(item.id)}
                  >
                    ×
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {selected && createPortal(
        <div
          className="admin-overlay"
          role="dialog"
          aria-modal="true"
          aria-label="Notification details"
          onMouseDown={(event) => { if (event.target === event.currentTarget) setSelected(null); }}
        >
          <div className="admin-panel notification-detail">
            <div className="admin-head">
              <div>
                <div className="eyebrow">Notification</div>
                <h2>{selected.title || "Alert"}</h2>
              </div>
              <button type="button" className="ghost compact" onClick={() => setSelected(null)} aria-label="Close">×</button>
            </div>
            <div className={`alert ${selected.level === "error" ? "error" : selected.level === "warn" ? "warn" : selected.level === "success" ? "success" : "info"}`}>
              <VaultMarked text={selected.message} />
            </div>
            {selected.detail && selected.detail !== selected.message && (
              <p className="note" style={{ marginTop: 12, whiteSpace: "pre-wrap" }}><VaultMarked text={selected.detail} /></p>
            )}
            {(selected.projectName || selected.reviewName || selected.filename || selected.reviewId || selected.scanSpeed || selected.provider || selected.model) && (
              <dl className="notification-context">
                {selected.projectName && <div><dt>Project</dt><dd>{selected.projectName}</dd></div>}
                {selected.reviewName && <div><dt>Review</dt><dd>{selected.reviewName}</dd></div>}
                {selected.filename && <div><dt>Package</dt><dd><code>{selected.filename}</code></dd></div>}
                {(selected.scanSpeed || selected.provider || selected.model) && (
                  <div><dt>Scan</dt><dd>{[selected.scanSpeed, selected.provider, selected.model].filter(Boolean).join(" · ")}</dd></div>
                )}
                {selected.reviewId && <div><dt>Review ID</dt><dd><code>{selected.reviewId}</code></dd></div>}
              </dl>
            )}
            <p className="note" style={{ marginTop: 12 }}>{new Date(selected.ts).toLocaleString()}</p>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 16 }}>
              {selected.reviewId && onOpenReview && (
                <button
                  type="button"
                  className="primary"
                  onClick={() => {
                    const reviewId = selected.reviewId;
                    const tab = selected.tab;
                    setSelected(null);
                    onOpenReview(reviewId, tab);
                  }}
                >
                  {selected.actionLabel || "Open review"}
                </button>
              )}
              {!selected.reviewId && selected.projectId && onOpenProject && (
                <button
                  type="button"
                  className="primary"
                  onClick={() => {
                    setSelected(null);
                    onOpenProject(selected.projectId);
                  }}
                >
                  {selected.actionLabel || "Open project"}
                </button>
              )}
              <button
                type="button"
                className="secondary"
                onClick={() => { dismissNotification(selected.id); setSelected(null); }}
              >
                Dismiss
              </button>
              <button type="button" className={selected.reviewId ? "secondary" : "primary"} onClick={() => setSelected(null)}>Close</button>
            </div>
          </div>
        </div>,
        document.body,
      )}
    </div>
  );
}

function parseManifestComponents(xml, packageName) {
  const groups = { activities: [], services: [], receivers: [], providers: [] };
  const tagPattern = /<(activity|activity-alias|service|receiver|provider)\b([\s\S]*?)>/g;
  let match;
  while ((match = tagPattern.exec(String(xml || "")))) {
    const kind = match[1] === "activity-alias" ? "activity" : match[1];
    const attrs = match[2];
    const nameMatch = /android:name="([^"]+)"/.exec(attrs);
    if (!nameMatch) continue;
    let name = nameMatch[1];
    if (name.startsWith(".")) name = `${packageName}${name}`;
    else if (!name.includes(".")) name = `${packageName}.${name}`;
    const exported = /android:exported="true"/.test(attrs);
    const permission = (/android:permission="([^"]+)"/.exec(attrs) || [])[1] || null;
    const authorities = (/android:authorities="([^"]+)"/.exec(attrs) || [])[1] || null;
    const key = kind === "activity" ? "activities" : kind === "service" ? "services" : kind === "receiver" ? "receivers" : "providers";
    groups[key].push({ name, exported, permission, authorities });
  }
  return groups;
}

function isMappingFile(file) {
  const name = String(file?.name || "").toLowerCase();
  return /(^|\/)(mapping\.txt|proguard\.map)$/.test(name)
    || /\.(tiny|mapping|map)$/.test(name)
    || /proguard|r8.?map|mapping/.test(name);
}

function isAndroidPackageArchive(file) {
  return /\.(apk|aab|apks|xapk|apkm)$/i.test(String(file?.name || ""));
}

function isIosPackageArchive(file) {
  return /\.ipa$/i.test(String(file?.name || ""));
}

function isPackageArchive(file) {
  return PACKAGE_ARCHIVE_RE.test(String(file?.name || ""));
}

const SETTINGS_KEY = "helioscan.settings.v1";
const SCAN_SPEED_OPTIONS = [
  { id: "turbo", label: "Turbo", description: "Deterministic checks with remediation guidance. No AI calls or tokens.", estimate: "Seconds–1 minute" },
  { id: "fast", label: "Fast", description: "One AI pass over the highest-priority evidence with full remediation patches and PoCs.", estimate: "3-10 minutes" },
  { id: "moderate", label: "Moderate", description: "Bounded tool-driven AI review with full remediation patches and PoCs.", estimate: "5-15 minutes" },
  { id: "slow", label: "Thorough", description: "Deeper AI review with remediation patches and PoCs.", estimate: "15-30 minutes" },
  { id: "deep", label: "Deep", description: "Maximum coverage and deepest AI review.", estimate: "20-50 minutes" },
];

function scanSpeedOption(id) {
  return SCAN_SPEED_OPTIONS.find((option) => option.id === id) || SCAN_SPEED_OPTIONS[1];
}

function isBudgetNotice(message) {
  return /timed?\s*out|timeout|deadline|aborted|did not finish|overloaded|rate.?limit|too many requests|\b429\b|\b502\b|\b503\b|\b504\b|upstream request failed|temporarily unavailable|connection reset|ECONNRESET|ETIMEDOUT|socket hang up/i.test(String(message || ""));
}

const DEFAULT_BRANDING = {
  brand_name: "Helio Scan",
  tagline: "AI Powered Mobile Analysis",
  logo_url: "/logo.png",
  primary_color: "#0b6bcb",
  accent_color: "#1f8a4c",
};
const DEFAULT_PREFERENCES = {
  theme: "dark",
  default_enrich: true,
  terminal_timestamps: true,
  terminal_autoscroll: true,
  terminal_filter: "all",
};

function resolveStoredTheme(value) {
  if (value === "light" || value === "dark") return value;
  // Migrate legacy "system" preference to an explicit light/dark choice.
  if (value === "system" && typeof window !== "undefined") {
    return window.matchMedia?.("(prefers-color-scheme: dark)")?.matches ? "dark" : "light";
  }
  return DEFAULT_PREFERENCES.theme;
}

const PLAYGROUND_OPEN_KEY = "helioscan.playground.open.v1";

function loadPlaygroundOpenIds() {
  try {
    const parsed = JSON.parse(localStorage.getItem(PLAYGROUND_OPEN_KEY) || "[]");
    return new Set(Array.isArray(parsed) ? parsed.filter((id) => typeof id === "string") : []);
  } catch {
    return new Set();
  }
}

function loadPreferences() {
  try {
    const stored = JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}");
    const theme = resolveStoredTheme(stored.theme);
    const filter = ["all", "stages", "findings", "warnings", "commands"].includes(stored.terminal_filter)
      ? stored.terminal_filter
      : DEFAULT_PREFERENCES.terminal_filter;
    return {
      ...DEFAULT_PREFERENCES,
      ...stored,
      theme,
      terminal_filter: filter,
      default_enrich: stored.default_enrich !== false,
      terminal_timestamps: stored.terminal_timestamps !== false,
      terminal_autoscroll: stored.terminal_autoscroll !== false,
    };
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
}

const STAGES = [
  ["queued", "Queued"],
  ["extracting", "Extracting"],
  ["detecting", "Detecting stack"],
  ["collecting", "Collecting facts"],
  ["auditing", "Dependency audit"],
  ["syntax", "Syntax checks"],
  ["analyzing", "Reviewing code"],
  ["llm", "AI review"],
  ["validating", "Validating findings"],
  ["enriching", "Enriching findings"],
  ["rendering", "Rendering report"],
  ["completed", "Complete"],
];

function stagesForReview(review) {
  const deterministic = review?.review_mode_override === "deterministic"
    || review?.review_mode_requested === "deterministic";
  return deterministic
    ? STAGES.filter(([id]) => id !== "llm" && id !== "enriching")
    : STAGES;
}

function reviewStages(review) {
  const provider = String(review?.review_provider || "").trim();
  // The selected model is shown in the header bubble. Keep the stage label
  // focused on the provider so it stays readable in the pipeline.
  const label = provider ? `AI review · ${provider}` : "AI review";
  return stagesForReview(review).map(([id, stageLabel]) => (id === "llm" ? [id, label] : [id, stageLabel]));
}

// Map pointer coordinates through object-fit: contain. The element box can
// be wider or taller than the rendered emulator frame; treating the whole box
// as the screen makes taps land on the wrong key after a resize.
function containedImageBox(image, mappedWidth, mappedHeight) {
  const rect = image.getBoundingClientRect();
  const naturalWidth = Number(image.naturalWidth || image.width || mappedWidth || 0);
  const naturalHeight = Number(image.naturalHeight || image.height || mappedHeight || 0);
  if (!rect.width || !rect.height || !naturalWidth || !naturalHeight) return null;
  const scale = Math.min(rect.width / naturalWidth, rect.height / naturalHeight);
  const width = naturalWidth * scale;
  const height = naturalHeight * scale;
  return {
    left: rect.left + (rect.width - width) / 2,
    top: rect.top + (rect.height - height) / 2,
    width,
    height,
    mapWidth: Number(mappedWidth) || naturalWidth,
    mapHeight: Number(mappedHeight) || naturalHeight,
  };
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  return `${(value / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function apkJavaFileKey(entryPath) {
  return String(entryPath || "").replace(/^sources\//, "");
}

function Badge({ tone = "neutral", children }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

const FILE_TREE_MAX_MATCHES = 10000;

function fileTreePathParts(entryPath) {
  return String(entryPath || "")
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .split("/")
    .filter(Boolean)
    .map((part) => part.endsWith("!")
      ? { name: part.slice(0, -1), container: true }
      : { name: part, container: false });
}

function buildFileDirectoryTree(entries = []) {
  const root = { name: "", path: "", directories: new Map(), files: [] };
  for (const entry of entries) {
    if (!entry || !entry.path) continue;
    const parts = fileTreePathParts(entry.path);
    if (!parts.length) continue;
    if (entry.directory) {
      let node = root;
      for (let index = 0; index < parts.length; index += 1) {
        const part = parts[index];
        const path = parts.slice(0, index + 1).map((item) => item.name).join("/");
        let child = node.directories.get(part.name);
        if (!child) {
          child = { name: part.name, path, directories: new Map(), files: [], container: part.container };
          node.directories.set(part.name, child);
        } else if (part.container) {
          child.container = true;
        }
        node = child;
      }
      continue;
    }
    let node = root;
    for (let index = 0; index < parts.length - 1; index += 1) {
      const part = parts[index];
      const path = parts.slice(0, index + 1).map((item) => item.name).join("/");
      let child = node.directories.get(part.name);
      if (!child) {
        child = { name: part.name, path, directories: new Map(), files: [], container: part.container };
        node.directories.set(part.name, child);
      } else if (part.container) {
        child.container = true;
      }
      node = child;
    }
    const leaf = parts[parts.length - 1];
    node.files.push({ ...entry, name: leaf.name });
  }
  const finalize = (node) => {
    const directories = [...node.directories.values()]
      .sort((left, right) => left.name.localeCompare(right.name))
      .map(finalize);
    const dirByName = new Map(directories.map((directory) => [directory.name, directory]));
    const files = [];
    for (const file of node.files) {
      const matchingDirectory = dirByName.get(file.name);
      const normalizedPath = String(file.path || "").replace(/^\/+/, "");
      if (matchingDirectory && !normalizedPath.includes("!/") && normalizedPath === matchingDirectory.path) {
        // A nested split APK is shown once as an expandable container with
        // its size; hide the duplicate flat .apk file row beside it.
        if (!matchingDirectory.size && file.size) matchingDirectory.size = Number(file.size) || 0;
        matchingDirectory.container = true;
        continue;
      }
      files.push(file);
    }
    return {
      name: node.name,
      path: node.path,
      container: Boolean(node.container),
      size: Number(node.size) || 0,
      directories,
      files: files.sort((left, right) => left.name.localeCompare(right.name)),
    };
  };
  return finalize(root);
}

function filterFileDirectoryTree(node, matches, budget) {
  if (!node) return null;
  const directories = [];
  for (const child of node.directories) {
    if (budget.left <= 0) break;
    const filtered = filterFileDirectoryTree(child, matches, budget);
    if (filtered) directories.push(filtered);
  }
  const files = [];
  for (const file of node.files) {
    if (budget.left <= 0) break;
    if (matches(file)) {
      files.push(file);
      budget.left -= 1;
    }
  }
  if (!directories.length && !files.length) return null;
  return { ...node, directories, files };
}

function FileDirectoryBranch({
  node,
  depth = 0,
  isExpanded,
  onToggle,
  selectedPath,
  onSelect,
  getPseudo,
}) {
  return (
    <>
      {node.directories.map((directory) => {
        const open = isExpanded(directory.path);
        return (
          <React.Fragment key={`dir:${directory.path}`}>
            <button
              type="button"
              className={`apk-tree-row is-dir${open ? " open" : ""}`}
              style={{ paddingLeft: 8 + depth * 14 }}
              onClick={() => onToggle(directory.path)}
              title={directory.path}
            >
              <span className="apk-tree-icon">{open ? "▾" : "▸"}</span>
              <span className="apk-tree-name">
                {directory.name}
                {directory.container && <span className="apk-tree-tag">APK</span>}
              </span>
              {directory.size ? <small>{formatBytes(directory.size)}</small> : null}
            </button>
            {open && (
              <FileDirectoryBranch
                node={directory}
                depth={depth + 1}
                isExpanded={isExpanded}
                onToggle={onToggle}
                selectedPath={selectedPath}
                onSelect={onSelect}
                getPseudo={getPseudo}
              />
            )}
          </React.Fragment>
        );
      })}
      {node.files.map((file) => {
        const pseudo = getPseudo ? getPseudo(file) : null;
        const suffix = pseudo ? ` → ${pseudo.suggested_name || pseudo.suggested}` : "";
        const sizeText = `${pseudo ? `${Number(pseudo.confidence || 0).toFixed(2)} · ` : ""}${formatBytes(file.size || 0)}`;
        return (
          <button
            key={`file:${file.path}`}
            type="button"
            className={`apk-tree-row is-file${selectedPath === file.path ? " active" : ""}`}
            style={{ paddingLeft: 8 + depth * 14 + 14 }}
            onClick={() => onSelect(file)}
            title={pseudo ? `${file.path} — heuristic pseudo-name: ${pseudo.suggested}` : file.path}
          >
            <span className="apk-tree-icon">·</span>
            <span className="apk-tree-name">{file.name}{suffix}</span>
            <small>{sizeText}</small>
          </button>
        );
      })}
    </>
  );
}

function FileDirectoryTree({
  entries = [],
  query = "",
  matchesFile = null,
  selectedPath = "",
  onSelect = () => {},
  getPseudo = null,
  emptyText = "No matching files.",
}) {
  const [expanded, setExpanded] = useState(() => new Set());
  const [searchCollapsed, setSearchCollapsed] = useState(() => new Set());
  const tree = useMemo(() => buildFileDirectoryTree(entries), [entries]);
  const queryText = String(query || "").trim().toLowerCase();
  const queryActive = Boolean(queryText);
  const filteredTree = useMemo(() => {
    if (!queryActive) return tree;
    const budget = { left: FILE_TREE_MAX_MATCHES };
    const match = (file) => {
      if (matchesFile) return matchesFile(file, queryText);
      return String(file.path || "").toLowerCase().includes(queryText);
    };
    return filterFileDirectoryTree(tree, match, budget)
      || { name: "", path: "", directories: [], files: [] };
  }, [tree, queryText, queryActive, matchesFile]);

  useEffect(() => {
    setSearchCollapsed(new Set());
  }, [queryText]);

  useEffect(() => {
    if (!selectedPath) return;
    const parents = String(selectedPath).replace(/\\/g, "/").split("/").filter(Boolean)
      .map((part) => (part.endsWith("!") ? part.slice(0, -1) : part));
    parents.pop();
    if (!parents.length) return;
    setExpanded((current) => {
      const next = new Set(current);
      let path = "";
      let changed = false;
      for (const part of parents) {
        path = path ? `${path}/${part}` : part;
        if (!next.has(path)) {
          next.add(path);
          changed = true;
        }
      }
      return changed ? next : current;
    });
  }, [selectedPath]);

  const toggle = (path) => {
    const update = (current) => {
      const next = new Set(current);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    };
    if (queryActive) setSearchCollapsed(update);
    else setExpanded(update);
  };
  const isExpanded = (path) => (queryActive ? !searchCollapsed.has(path) : expanded.has(path));
  const empty = !filteredTree.directories.length && !filteredTree.files.length;
  return (
    <div className="apk-tree">
      {empty ? <p className="note">{emptyText}</p> : (
        <FileDirectoryBranch
          node={filteredTree}
          isExpanded={isExpanded}
          onToggle={toggle}
          selectedPath={selectedPath}
          onSelect={onSelect}
          getPseudo={getPseudo}
        />
      )}
    </div>
  );
}

function brandInitials(name) {
  return String(name || "")
    .split(/\s+/)
    .filter(Boolean)
    .map((word) => word[0])
    .join("")
    .slice(0, 2)
    .toUpperCase() || "CR";
}

function ThemeIcon({ theme }) {
  if (theme === "dark") {
    return (
      <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
        <path fill="currentColor" d="M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79Z" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
    </svg>
  );
}

function BrandMark({ branding = DEFAULT_BRANDING }) {
  const logo = branding?.logo_url;
  const candidates = [...new Set([logo, "/logo.png"].filter(Boolean))];
  const [failedSources, setFailedSources] = useState([]);
  useEffect(() => { setFailedSources([]); }, [logo]);
  const src = candidates.find((candidate) => !failedSources.includes(candidate));
  return (
    <div className={`brand-mark${src ? " has-logo" : ""}`} aria-hidden="true">
      {src ? (
        <img
          src={src}
          alt=""
          onError={() => setFailedSources((current) => (current.includes(src) ? current : [...current, src]))}
        />
      ) : brandInitials(branding?.brand_name)}
    </div>
  );
}

const SOCIAL_LINKS = [
  { id: "x", label: "X", href: "https://x.com/joehelle" },
  { id: "linkedin", label: "LinkedIn", href: "https://www.linkedin.com/in/joe-helle/" },
  { id: "medium", label: "Medium", href: "https://medium.themayor.tech" },
  { id: "youtube", label: "YouTube", href: "https://www.youtube.com/@iamthemayor11" },
];

const SOCIAL_PATHS = {
  github: "M12 .5C5.73.5.75 5.48.75 11.75c0 4.97 3.22 9.18 7.69 10.67.56.1.77-.24.77-.54v-2.1c-3.13.68-3.79-1.32-3.79-1.32-.51-1.3-1.25-1.65-1.25-1.65-1.02-.7.08-.69.08-.69 1.13.08 1.73 1.16 1.73 1.16 1 1.72 2.63 1.22 3.27.93.1-.72.39-1.22.71-1.5-2.5-.29-5.13-1.25-5.13-5.57 0-1.23.44-2.24 1.16-3.03-.12-.29-.5-1.43.11-2.98 0 0 .95-.3 3.1 1.16a10.8 10.8 0 0 1 2.82-.38c.96 0 1.92.13 2.82.38 2.15-1.46 3.1-1.16 3.1-1.16.61 1.55.23 2.69.11 2.98.72.79 1.16 1.8 1.16 3.03 0 4.33-2.64 5.27-5.15 5.56.4.35.76 1.03.76 2.08v3.08c0 .3.2.65.78.54 4.46-1.49 7.68-5.7 7.68-10.67C23.25 5.48 18.27.5 12 .5z",
  x: "M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z",
  linkedin: "M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 1 1 0-4.124 2.062 2.062 0 0 1 0 4.124zM7.119 20.452H3.554V9h3.565v11.452z",
  medium: "M13.54 12a6.8 6.8 0 0 1-6.77 6.82A6.8 6.8 0 0 1 0 12a6.8 6.8 0 0 1 6.77-6.82A6.8 6.8 0 0 1 13.54 12zM20.96 12c0 3.54-1.51 6.42-3.38 6.42-1.87 0-3.39-2.88-3.39-6.42s1.52-6.42 3.39-6.42 3.38 2.88 3.38 6.42M24 12c0 3.17-.53 5.75-1.19 5.75-.66 0-1.19-2.58-1.19-5.75s.53-5.75 1.19-5.75S24 8.83 24 12z",
  youtube: "M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814zM9.545 15.568V8.432L15.818 12l-6.273 3.568z",
};

function SocialIcon({ name }) {
  const path = SOCIAL_PATHS[name];
  if (!path) return null;
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path fill="currentColor" d={path} />
    </svg>
  );
}

function AppFooter() {
  const year = new Date().getFullYear();
  return (
    <footer className="app-footer">
      <div className="app-footer-inner">
        <span>© {year} TheMayor - Joe Helle. All rights reserved.</span>
        <nav className="social-links" aria-label="Social links">
          {SOCIAL_LINKS.map((link) => (
            <a key={link.id} href={link.href} target="_blank" rel="noreferrer" aria-label={link.label} title={link.label}>
              <SocialIcon name={link.id} />
            </a>
          ))}
        </nav>
      </div>
    </footer>
  );
}

function reviewNameFromFile(file) {
  return String(file?.name || "")
    .replace(/\.(zip|tar|tar\.gz|tgz|apk|aab|apks|xapk|apkm|ipa)$/i, "")
    .replace(/[_-]+/g, " ")
    .trim();
}

function reviewNameFromPath(value) {
  return String(value || "").split("/").filter(Boolean)[0]?.replace(/[_-]+/g, " ").trim() || "";
}

function reviewNameFromRepo(value) {
  try {
    const parts = new URL(value).pathname.split("/").filter(Boolean);
    return String(parts.pop() || "").replace(/\.git$/i, "").replace(/[_-]+/g, " ").trim();
  } catch {
    return "";
  }
}

function ProjectCreatePanel({ onCreate, onBack, busy, progress, error, notice, defaultScanSpeed = "fast", defaults = null }) {
  const today = new Date().toISOString().slice(0, 10);
  const [form, setForm] = useState({
    app_name: "",
    client: "",
    start_date: today,
    due_date: "",
    engagement_notes: "",
    contextNote: "",
    scan_speed: defaults?.scan_speed || defaultScanSpeed,
    ai_only: Boolean(defaults?.ai_only),
    schedule_enabled: false,
    schedule_cadence: "daily",
    schedule_interval_minutes: 60,
    schedule_time_of_day: "02:00",
    schedule_days_of_week: [1, 2, 3, 4, 5],
    schedule_timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
    schedule_ai_provider: "",
    schedule_ai_model: "",
  });
  const selectedSpeed = scanSpeedOption(form.scan_speed);
  const [aiSettings, setAiSettings] = useState({});
  const timezones = (() => {
    try { return Intl.supportedValuesOf("timeZone"); } catch { return ["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London", "Europe/Berlin", "Asia/Tokyo", "Australia/Sydney"]; }
  })();
  const scheduleModels = form.schedule_ai_provider
    ? modelsForProvider(aiSettings, form.schedule_ai_provider)
    : [];

  useEffect(() => {
    let active = true;
    getSettings()
      .then((settings) => { if (active) setAiSettings(settings || {}); })
      .catch(() => { /* model catalog is optional */ });
    return () => { active = false; };
  }, []);
  const [source, setSource] = useState(null);
  const [companion, setCompanion] = useState(null);
  const [mappingFile, setMappingFile] = useState(null);
  const [autoName, setAutoName] = useState("");
  const [repoUrl, setRepoUrl] = useState("");
  const [dragOver, setDragOver] = useState(false);
  const [localError, setLocalError] = useState("");
  const zipInput = useRef(null);
  const folderInput = useRef(null);
  const companionZipInput = useRef(null);
  const companionFolderInput = useRef(null);
  const mappingInput = useRef(null);
  const androidPrimary = Boolean(source?.archive && isAndroidPackageArchive(source.archive));
  const packagePrimary = Boolean(source?.archive && (isAndroidPackageArchive(source.archive) || isIosPackageArchive(source.archive)));

  function chooseSource(nextSource, suggestedName = "") {
    setSource(nextSource);
    setLocalError("");
    const isAndroid = Boolean(nextSource?.archive && isAndroidPackageArchive(nextSource.archive));
    const isIos = Boolean(nextSource?.archive && isIosPackageArchive(nextSource.archive));
    if (!isAndroid) setMappingFile(null);
    if (!isAndroid && !isIos) setCompanion(null);
    const suggested = String(suggestedName || "").trim();
    if (!suggested) return;
    setForm((current) => {
      const currentName = current.app_name.trim();
      if (currentName && currentName !== autoName.trim()) return current;
      return { ...current, app_name: suggested };
    });
    setAutoName(suggested);
  }

  function useRepositoryUrl() {
    const value = repoUrl.trim();
    if (!value) return;
    chooseSource({ repo_url: value, label: value }, reviewNameFromRepo(value));
  }

  async function handleDrop(event) {
    event.preventDefault();
    setDragOver(false);
    if (busy) return;
    const files = Array.from(event.dataTransfer.files || []);
    const pkg = files.find(isAndroidPackageArchive) || files.find(isIosPackageArchive) || files.find(isPackageArchive);
    const isAndroidPkg = Boolean(pkg && isAndroidPackageArchive(pkg));
    const isIosPkg = Boolean(pkg && isIosPackageArchive(pkg));
    const map = isAndroidPkg ? files.find(isMappingFile) : null;
    const others = files.filter((file) => file !== pkg && file !== map);
    if (pkg && (isAndroidPkg || isIosPkg) && (map || others.length)) {
      chooseSource({ archive: pkg, label: pkg.name }, reviewNameFromFile(pkg));
      if (map) setMappingFile(map);
      if (others.length === 1 && isPackageArchive(others[0]) && !isAndroidPackageArchive(others[0]) && !isIosPackageArchive(others[0])) {
        setCompanion({ archive: others[0], label: others[0].name });
      } else if (others.length) {
        try {
          const result = await collectDroppedItems(event.dataTransfer.items || []);
          const companionFiles = (result.files || []).filter((item) => {
            const name = String(item.path || item.file?.name || "").toLowerCase();
            return !isAndroidPackageArchive({ name }) && !isIosPackageArchive({ name }) && !isMappingFile({ name });
          });
          if (companionFiles.length) {
            setCompanion({
              files: companionFiles,
              sensitive: result.sensitive,
              name: "companion source",
              label: `${companionFiles.length} source files`,
            });
          }
        } catch {
          // Keep the package even if companion folder parsing fails.
        }
      }
      return;
    }
    if (pkg && files.length === 1) {
      chooseSource({ archive: pkg, label: pkg.name }, reviewNameFromFile(pkg));
      return;
    }
    try {
      const result = await collectDroppedItems(event.dataTransfer.items || []);
      if (!result.files.length) throw new Error("No reviewable files were found in that drop.");
      chooseSource({
        files: result.files,
        sensitive: result.sensitive,
        name: "dropped folder",
        skipped: result.skipped,
        label: `${result.files.length} files`,
      }, reviewNameFromPath(result.files[0]?.path));
    } catch (dropError) {
      setLocalError(dropError.message);
    }
  }

  function handleZipInput(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (file) chooseSource({ archive: file, label: file.name }, reviewNameFromFile(file));
  }

  function handleFolderInput(event) {
    try {
      const folderName = event.target.files?.[0]?.webkitRelativePath?.split("/")[0] || "folder upload";
      const result = filesFromInput(event.target.files);
      event.target.value = "";
      if (!result.files.length) throw new Error("No reviewable files were found in that folder.");
      chooseSource({
        files: result.files,
        sensitive: result.sensitive,
        name: "folder upload",
        skipped: result.skipped,
        label: `${result.files.length} files`,
      }, folderName);
    } catch (folderError) {
      setLocalError(folderError.message);
    }
  }

  function submit() {
    if (!source) {
      setLocalError("Choose a ZIP or folder first.");
      return;
    }
    if (!form.app_name.trim()) {
      setLocalError("Review name is required.");
      return;
    }
    setLocalError("");
    onCreate({
      ...source,
      companion_archive: companion?.archive || null,
      companion_files: companion?.files || null,
      companion_sensitive: companion?.sensitive || null,
      companion_name: companion?.name || null,
      mapping: mappingFile || null,
      scan_speed: form.scan_speed,
      ai_only: form.ai_only,
      project_id: defaults?.project_id || undefined,
      contextNote: form.contextNote,
      app_name: form.app_name.trim(),
      client: form.client.trim(),
      start_date: form.start_date,
      due_date: form.due_date,
      engagement_notes: form.engagement_notes.trim(),
      schedule: form.schedule_enabled ? {
        cadence: form.schedule_cadence,
        interval_minutes: form.schedule_interval_minutes,
        time_of_day: form.schedule_time_of_day,
        days_of_week: form.schedule_days_of_week,
        timezone: form.schedule_timezone,
        ai_provider: form.schedule_ai_provider,
        ai_model: form.schedule_ai_model,
      } : null,
    });
  }

  return (
    <section className="project-create">
      <div className="project-create-head">
        <div>
          <div className="eyebrow">New review</div>
          <h1>Create a review</h1>
          <p className="lede">Choose a source and scan settings.</p>
        </div>
        <button type="button" className="secondary" onClick={onBack}>Cancel</button>
      </div>

      {error && (
        <div className="alert error runner-error">
          <span>{error}</span>
          <button type="button" className="ghost compact" onClick={() => window.location.reload()}>Retry</button>
        </div>
      )}
      {localError && <div className="alert error">{localError}</div>}

      <div className="project-create-grid single">
        <div className="panel">
          <h3>Source</h3>
          <label className="settings-field">
            <span>Review name</span>
            <input
              type="text"
              maxLength={120}
              value={form.app_name}
              disabled={busy}
              placeholder="Auto-filled from the upload"
              onChange={(event) => setForm({ ...form, app_name: event.target.value })}
            />
          </label>

          <div
            className={`project-create-drop${dragOver ? " dragging" : ""}${source ? " has-source" : ""}`}
            onDragOver={(event) => { event.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
          >
            <div className="drop-icon" aria-hidden="true">⌁</div>
            {source ? (
              <>
                <strong>{source.label}</strong>
                <button type="button" className="ghost" onClick={() => { setSource(null); setCompanion(null); setMappingFile(null); }}>Remove</button>
              </>
            ) : (
              <>
                <strong>Drop ZIP, APK, AAB, IPA, or folder here</strong>
                <p>Read-only. Nothing is executed.</p>
                <div className="drop-actions">
                  <button type="button" className="primary" disabled={busy} onClick={() => zipInput.current?.click()}>Choose package</button>
                  <button type="button" className="secondary" disabled={busy} onClick={() => folderInput.current?.click()}>Choose folder</button>
                </div>
              </>
            )}
            <input ref={zipInput} type="file" accept={PACKAGE_ACCEPT} hidden onChange={handleZipInput} />
            <input ref={folderInput} type="file" hidden multiple webkitdirectory="" directory="" onChange={handleFolderInput} />
          </div>

          {packagePrimary && (
            <div className="apk-dual-upload">
              <label className="settings-field">
                <span>Companion source <small>optional</small></span>
                <small className="settings-hint">Project tree for dual {androidPrimary ? "APK" : "IPA"} + source analysis. The {androidPrimary ? "APK" : "IPA"} stays authoritative for shipping claims.</small>
                {companion ? (
                  <div className="drop-actions" style={{ marginTop: 6 }}>
                    <strong>{companion.label}</strong>
                    <button type="button" className="ghost" disabled={busy} onClick={() => setCompanion(null)}>Remove</button>
                  </div>
                ) : (
                  <div className="drop-actions" style={{ marginTop: 6 }}>
                    <button type="button" className="secondary" disabled={busy} onClick={() => companionZipInput.current?.click()}>Source ZIP</button>
                    <button type="button" className="secondary" disabled={busy} onClick={() => companionFolderInput.current?.click()}>Source folder</button>
                  </div>
                )}
                <input
                  ref={companionZipInput}
                  type="file"
                  accept=".zip,application/zip"
                  hidden
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    event.target.value = "";
                    if (file) setCompanion({ archive: file, label: file.name });
                  }}
                />
                <input
                  ref={companionFolderInput}
                  type="file"
                  hidden
                  multiple
                  webkitdirectory=""
                  directory=""
                  onChange={(event) => {
                    try {
                      const result = filesFromInput(event.target.files);
                      event.target.value = "";
                      if (!result.files.length) throw new Error("No companion source files found.");
                      setCompanion({
                        files: result.files,
                        sensitive: result.sensitive,
                        name: "companion source",
                        label: `${result.files.length} source files`,
                      });
                    } catch (folderError) {
                      setLocalError(folderError.message);
                    }
                  }}
                />
              </label>
              {androidPrimary && (
              <label className="settings-field">
                <span>Mapping file <small>optional</small></span>
                <small className="settings-hint">Recommended for obfuscated release APKs: ProGuard/R8 mapping.txt (or Tiny/Enigma) restores original names in decompiled views and improves analyst and AI understanding.</small>
                {mappingFile ? (
                  <div className="drop-actions" style={{ marginTop: 6 }}>
                    <strong>{mappingFile.name}</strong>
                    <button type="button" className="ghost" disabled={busy} onClick={() => setMappingFile(null)}>Remove</button>
                  </div>
                ) : (
                  <div className="drop-actions" style={{ marginTop: 6 }}>
                    <button type="button" className="secondary" disabled={busy} onClick={() => mappingInput.current?.click()}>Choose mapping</button>
                  </div>
                )}
                <input
                  ref={mappingInput}
                  type="file"
                  accept=".txt,.map,.tiny,.mapping,text/plain"
                  hidden
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    event.target.value = "";
                    if (file) setMappingFile(file);
                  }}
                />
              </label>
              )}
            </div>
          )}

          <div className="repo-import">
            <input
              type="url"
              value={repoUrl}
              disabled={busy}
              placeholder="https://github.com/owner/repo"
              aria-label="Public repository URL"
              onChange={(event) => setRepoUrl(event.target.value)}
              onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); useRepositoryUrl(); } }}
            />
            <button type="button" className="secondary" disabled={busy || !repoUrl.trim()} onClick={useRepositoryUrl}>
              Use repository
            </button>
          </div>
          <small className="repo-import-hint">Public repositories only. HTTP is allowed only for administrator-allowlisted internal hosts.</small>

          <label className="settings-field">
            <span>Scan context <small>optional</small></span>
            <textarea
              className="context-input"
              maxLength={4000}
              value={form.contextNote}
              disabled={busy}
              placeholder="Optional context for the reviewer"
              onChange={(event) => setForm({ ...form, contextNote: event.target.value })}
            />
            <small className="settings-hint">{form.contextNote.length}/4000</small>
          </label>

          <label className="settings-field">
            <span>Scan speed</span>
            <select
              value={form.scan_speed}
              disabled={busy}
              onChange={(event) => setForm({ ...form, scan_speed: event.target.value })}
            >
              {SCAN_SPEED_OPTIONS.map((option) => (
                <option key={option.id} value={option.id}>{option.label}</option>
              ))}
            </select>
            <small className="settings-hint">Estimated {selectedSpeed.estimate}. {selectedSpeed.ai === "agent" ? "Uses the agent tool loop." : selectedSpeed.ai === "single-pass" ? "Single AI pass; no tool loop." : "Deterministic only."}</small>
          </label>

          <label className="settings-check">
            <input
              type="checkbox"
              checked={form.ai_only}
              disabled={busy || selectedSpeed.ai === "none"}
              onChange={(event) => setForm({ ...form, ai_only: event.target.checked })}
            />
            <span>
              <strong>AI-only review (experimental)</strong>
              <small>Skip deterministic findings.</small>
            </span>
          </label>

          <div className="schedule-setup">
            <label className="settings-check">
              <input
                type="checkbox"
                checked={form.schedule_enabled}
                disabled={busy}
                onChange={(event) => setForm({ ...form, schedule_enabled: event.target.checked })}
              />
              <span>
                <strong>Schedule this project</strong>
                <small>Queue a fresh review from the retained source on a cadence.</small>
              </span>
            </label>
            {form.schedule_enabled && (
              <div className="schedule-setup-grid">
                <label className="settings-field">
                  <span>Schedule type</span>
                  <select
                    value={form.schedule_cadence}
                    disabled={busy}
                    onChange={(event) => setForm({ ...form, schedule_cadence: event.target.value })}
                  >
                    <option value="interval">Every N minutes</option>
                    <option value="daily">Daily</option>
                    <option value="weekly">Weekly</option>
                  </select>
                </label>
                {form.schedule_cadence === "interval" ? (
                  <label className="settings-field">
                    <span>Interval (minutes)</span>
                    <input
                      type="number"
                      min={5}
                      max={10080}
                      value={form.schedule_interval_minutes}
                      disabled={busy}
                      onChange={(event) => setForm({ ...form, schedule_interval_minutes: Number(event.target.value) })}
                    />
                  </label>
                ) : (
                  <label className="settings-field">
                    <span>Time of day</span>
                    <input
                      type="time"
                      value={form.schedule_time_of_day}
                      disabled={busy}
                      onChange={(event) => setForm({ ...form, schedule_time_of_day: event.target.value })}
                    />
                  </label>
                )}
                <label className="settings-field">
                  <span>Time zone</span>
                  <input
                    list="project-schedule-timezones"
                    value={form.schedule_timezone}
                    disabled={busy}
                    onChange={(event) => setForm({ ...form, schedule_timezone: event.target.value })}
                  />
                  <datalist id="project-schedule-timezones">{timezones.map((zone) => <option key={zone} value={zone} />)}</datalist>
                </label>
                {form.schedule_cadence === "weekly" && (
                  <div className="schedule-setup-days">
                    <span>Days</span>
                    {["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].map((day, index) => (
                      <label key={day} className="schedule-check">
                        <input
                          type="checkbox"
                          checked={form.schedule_days_of_week.includes(index)}
                          disabled={busy}
                          onChange={(event) => setForm({
                            ...form,
                            schedule_days_of_week: event.target.checked
                              ? [...new Set([...form.schedule_days_of_week, index])].sort((a, b) => a - b)
                              : form.schedule_days_of_week.filter((item) => item !== index),
                          })}
                        />
                        {day}
                      </label>
                    ))}
                  </div>
                )}
                <label className="settings-field">
                  <span>AI provider</span>
                  <select
                    value={form.schedule_ai_provider}
                    disabled={busy}
                    onChange={(event) => setForm({ ...form, schedule_ai_provider: event.target.value, schedule_ai_model: "" })}
                  >
                    <option value="">Project default</option>
                    {["opencode", "xai", "openai", "ollama"].map((provider) => <option key={provider} value={provider}>{provider}</option>)}
                  </select>
                </label>
                <label className="settings-field">
                  <span>AI model</span>
                  <select
                    value={form.schedule_ai_model}
                    disabled={busy}
                    onChange={(event) => setForm({ ...form, schedule_ai_model: event.target.value })}
                  >
                    <option value="">{form.schedule_ai_provider ? "Provider default" : "Project default"}</option>
                    {scheduleModels.map((model) => <option key={model.id} value={model.id}>{model.name || model.id}</option>)}
                  </select>
                </label>
              </div>
            )}
          </div>

          {busy && (
            <div className="upload-progress">
              <div className="progress-track"><div className="progress-fill" style={{ width: `${Math.max(4, Math.round(progress * 100))}%` }} /></div>
              <div className="progress-label">{Math.round(progress * 100)}% uploaded</div>
            </div>
          )}
        </div>
      </div>

      <div className="project-create-actions">
        <button type="button" className="secondary" onClick={onBack} disabled={busy}>Cancel</button>
        <button type="button" className="primary" onClick={submit} disabled={busy || !source || !form.app_name.trim()}>
          {busy ? "Creating review..." : "Create review"}
        </button>
      </div>
    </section>
  );
}

function StageTimeline({ review }) {
  const isPaused = review.status === "paused";
  const phase = isPaused ? (review.resume_from || review.stage) : review.stage;
  const stages = reviewStages(review);
  const indexByStage = Object.fromEntries(stages.map(([id], index) => [id, index]));
  const current = indexByStage[phase] ?? indexByStage[review.status] ?? 0;
  const isDone = review.status === "completed";
  const isFailed = review.status === "failed" || review.status === "cancelled";
  return (
    <div className="timeline">
      {stages.map(([id, label], index) => {
        const complete = isDone || (!isFailed && index < current);
        const active = !isDone && !isFailed && index === current;
        return (
          <div key={id} className={`timeline-item ${complete ? "complete" : ""} ${active ? "active" : ""} ${isFailed ? "failed" : ""}`}>
            <div className="timeline-dot">{complete ? "✓" : active ? "•" : index + 1}</div>
            <div className="timeline-label">{label}</div>
          </div>
        );
      })}
    </div>
  );
}

function ProvenanceStrip({ provenance }) {
  const data = provenance || {};
  const total = Number(data.confirmed_total) || 0;
  if (!total) return null;
  const deterministic = Number(data.confirmed_deterministic) || 0;
  const aiOnly = Number(data.confirmed_ai_only) || 0;
  const deterministicWidth = Math.round((deterministic / Math.max(1, total)) * 100);
  return (
    <div className="provenance-strip" aria-label="Finding provenance">
      <span className="provenance-label">Coverage</span>
      <div className="provenance-bar" title={`${deterministic} catalog or library rules · ${aiOnly} AI-only`}>
        {deterministic > 0 && <i className="det" style={{ width: `${deterministicWidth}%` }} />}
        {aiOnly > 0 && <i className="ai" style={{ width: `${100 - deterministicWidth}%` }} />}
      </div>
      <span className="provenance-value"><strong>{deterministic}</strong> catalog / library</span>
      <span className="provenance-value"><strong>{aiOnly}</strong> AI-only</span>
      <span className="provenance-value muted">{data.deterministic_share || 0}% without AI</span>
    </div>
  );
}

function SeverityStrip({ counts }) {
  const data = counts || { critical: 0, high: 0, medium: 0, low: 0 };
  const total = (data.critical || 0) + (data.high || 0) + (data.medium || 0) + (data.low || 0);
  return (
    <div className="severity-strip" aria-label="Finding counts by severity">
      <span className="severity-chip critical"><i />Critical <strong>{data.critical || 0}</strong></span>
      <span className="severity-chip high"><i />High <strong>{data.high || 0}</strong></span>
      <span className="severity-chip medium"><i />Medium <strong>{data.medium || 0}</strong></span>
      <span className="severity-chip low"><i />Low <strong>{data.low || 0}</strong></span>
      <span className="severity-total">{total} finding{total === 1 ? "" : "s"}</span>
    </div>
  );
}

function isLocalHost() {
  return ["localhost", "127.0.0.1", "::1"].includes(window.location.hostname);
}

function formatCost(value) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return "$0.00";
  if (number < 0.01) return `$${number.toFixed(4)}`;
  return `$${number.toFixed(2)}`;
}

function usageHasUnpriced(usage) {
  const data = usage || {};
  return (Number(data.unpriced_tokens) || 0) > 0 || (Number(data.unpriced_calls) || 0) > 0;
}

function formatUsageCost(usage) {
  const data = usage || {};
  const calls = Number(data.calls) || 0;
  const tokens = Number(data.total_tokens)
    || (Number(data.prompt_tokens) || 0) + (Number(data.completion_tokens) || 0);
  const cost = Number(data.cost_usd) || 0;
  if ((calls > 0 || tokens > 0) && usageHasUnpriced(data)) {
    if (cost > 0) return `${data.cost_estimated ? "~" : ""}${formatCost(cost)} + unpriced`;
    return "Unpriced";
  }
  return `${data.cost_estimated && cost > 0 ? "~" : ""}${formatCost(cost)}`;
}

function formatTokens(value) {
  const number = Number(value) || 0;
  if (number >= 1_000_000) return `${(number / 1_000_000).toFixed(1)}M`;
  if (number >= 1_000) return `${(number / 1_000).toFixed(1)}k`;
  return String(number);
}

function usageTotals(usage) {
  const data = usage || {};
  const calls = Number(data.calls) || 0;
  const tokens = Number(data.total_tokens)
    || (Number(data.prompt_tokens) || 0) + (Number(data.completion_tokens) || 0);
  const aiCost = Number(data.cost_usd) || 0;
  return {
    calls,
    tokens,
    cost: aiCost,
    totalCost: aiCost,
    estimated: Boolean(data.cost_estimated),
    unpriced: usageHasUnpriced(data),
    unpricedTokens: Number(data.unpriced_tokens) || 0,
    unpricedCalls: Number(data.unpriced_calls) || 0,
  };
}

function UsagePill({ usage, label = "Project cost" }) {
  const { calls, tokens, cost } = usageTotals(usage);
  const detail = Object.entries(usage?.models || {})
    .map(([model, bucket]) => {
      const unpriced = usageHasUnpriced(bucket);
      const bucketCost = Number(bucket.cost_usd) || 0;
      const costText = unpriced
        ? (bucketCost > 0 ? `${formatCost(bucketCost)} + unpriced` : "Unpriced")
        : formatCost(bucketCost);
      return `${model}: ${bucket.calls || 0} call${bucket.calls === 1 ? "" : "s"}, ${formatTokens(bucket.total_tokens)} tokens, ${costText}`;
    })
    .join("\n");
  const title = [`AI cost: ${formatUsageCost(usage)}`, detail].filter(Boolean).join("\n");
  return (
    <div className="usage-pill" title={title}>
      <span className="usage-label">{label}</span>
      <strong>{formatUsageCost(usage)}</strong>
      <span className="usage-sep">·</span>
      <span>{calls} call{calls === 1 ? "" : "s"}</span>
      <span className="usage-sep">·</span>
      <span>{formatTokens(tokens)} token{tokens === 1 ? "" : "s"}</span>
    </div>
  );
}

function formatUptime(seconds) {
  const total = Math.max(0, Number(seconds) || 0);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  if (days) return `${days}d ${hours}h`;
  if (hours) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

function formatElapsed(startedAt, finishedAt = null) {
  if (!startedAt) return "—";
  const start = new Date(startedAt).getTime();
  const end = finishedAt ? new Date(finishedAt).getTime() : Date.now();
  const seconds = Math.max(0, Math.floor((end - start) / 1000));
  const minutes = Math.floor(seconds / 60);
  return minutes ? `${minutes}m ${seconds % 60}s` : `${seconds}s`;
}

function StatusBar({ review }) {
  const scan = review.android_scan;
  if (scan?.status === "running") {
    const modules = Array.isArray(scan.modules) ? scan.modules : [];
    const done = modules.filter((module) => module.status && module.status !== "queued" && module.status !== "running").length;
    const pct = modules.length ? Math.round((done / modules.length) * 100) : 0;
    return (
      <div className="statusbar">
        <div className="statusbar-top">
          <div>
            <span className="status-kicker">Current stage</span>
            <strong>Android scan</strong>
          </div>
          <div className="statusbar-meta">
            <span>{pct}%</span>
            <span>{formatElapsed(scan.started_at)} elapsed</span>
            <span>{done}/{modules.length} modules</span>
          </div>
        </div>
        <div className="status-track">
          <div className="status-fill" style={{ width: `${Math.max(3, pct)}%` }} />
        </div>
      </div>
    );
  }
  const paused = review.status === "paused";
  const phase = paused ? (review.resume_from || review.stage) : review.stage;
  const stages = reviewStages(review);
  const indexByStage = Object.fromEntries(stages.map(([id], index) => [id, index]));
  const current = indexByStage[phase] ?? indexByStage[review.status] ?? 0;
  const progress = review.status === "completed" ? 100 : Math.round((current / Math.max(1, stages.length - 1)) * 100);
  const stageLabel = stages.find(([id]) => id === phase)?.[1] || phase || "Working";
  const label = paused
    ? `Paused at ${stageLabel}`
    : review.stage === "pausing"
      ? "Pausing"
      : review.stage === "restarting"
        ? "Restarting"
        : stageLabel;
  const finishedAt = ["completed", "failed", "cancelled"].includes(review.status)
    ? (review.completed_at || review.updated_at || review.created_at)
    : null;
  return (
    <div className="statusbar">
      <div className="statusbar-top">
        <div>
          <span className="status-kicker">Current stage</span>
          <strong>{label}</strong>
        </div>
        <div className="statusbar-meta">
          <span>{progress}%</span>
          <span>
            {review.status === "draft"
              ? "Not started"
              : `${formatElapsed(review.started_at || review.created_at, finishedAt)} elapsed`}
          </span>
          <span>{review.logs?.length || 0} events</span>
        </div>
      </div>
      <div className="status-track">
        <div className="status-fill" style={{ width: `${Math.max(3, progress)}%` }} />
      </div>
    </div>
  );
}

const LOG_FILTERS = {
  all: () => true,
  stages: (line) => line.level === "stage",
  findings: (line) => line.level === "finding",
  warnings: (line) => line.level === "warn" || line.level === "error",
  commands: (line) => line.level === "command" || line.level === "success",
};

function Terminal({ logs, prefs }) {
  const body = useRef(null);
  const stickToBottom = useRef(true);
  const showTimes = prefs?.terminal_timestamps !== false;
  const autoScroll = prefs?.terminal_autoscroll !== false;
  const filter = LOG_FILTERS[prefs?.terminal_filter] ? prefs.terminal_filter : "all";
  const visible = (logs || []).filter(LOG_FILTERS[filter]);

  useEffect(() => {
    if (body.current && autoScroll && stickToBottom.current) body.current.scrollTop = body.current.scrollHeight;
  }, [logs, autoScroll, filter]);

  function handleScroll() {
    const element = body.current;
    if (!element) return;
    stickToBottom.current = element.scrollHeight - element.scrollTop - element.clientHeight < 40;
  }

  return (
    <div className="terminal">
      <div className="terminal-head">
        <span>review terminal</span>
        <span className="terminal-count">
          {visible.length === logs?.length ? `${logs?.length || 0} lines` : `${visible.length} of ${logs?.length || 0} lines`}
        </span>
      </div>
      <div className="terminal-body" ref={body} onScroll={handleScroll}>
        {!logs?.length && <div className="terminal-empty">Waiting for the review worker...</div>}
        {Boolean(logs?.length) && !visible.length && (
          <div className="terminal-empty">No lines match the current log filter.</div>
        )}
        {visible.map((line, index) => (
          <div className={`terminal-line ${line.level || "info"}${showTimes ? "" : " no-time"}`} key={`${line.ts}-${index}`}>
            {showTimes && <span className="terminal-time">{new Date(line.ts).toLocaleTimeString()}</span>}
            <span className="terminal-level">{line.level || "info"}</span>
            <span className="terminal-message"><VaultMarked text={line.message} /></span>
          </div>
        ))}
      </div>
    </div>
  );
}

function LogPreview({ logs }) {
  const body = useRef(null);
  const stickToBottom = useRef(true);

  useEffect(() => {
    if (body.current && stickToBottom.current) body.current.scrollTop = body.current.scrollHeight;
  }, [logs]);

  function handleScroll() {
    const element = body.current;
    if (!element) return;
    stickToBottom.current = element.scrollHeight - element.scrollTop - element.clientHeight < 40;
  }

  return (
    <div className="log-preview-body" ref={body} onScroll={handleScroll}>
      {(logs || []).map((line, index) => (
        <div className={`log-preview-line ${line.level || "info"}`} key={`${line.ts}-${index}`}>
          <span>{new Date(line.ts).toLocaleTimeString()}</span>
          <strong>{line.level || "info"}</strong>
          <em><VaultMarked text={line.message} /></em>
        </div>
      ))}
    </div>
  );
}

function LiveFacts({ review }) {
  const partial = review.partial || {};
  const stats = partial.stats || {};
  const audits = partial.audits || [];
  const syntax = partial.syntax;
  const auditsComplete = partial.audits_complete === true || Boolean(syntax);
  const sensitive = partial.sensitive_artifacts || [];
  const envAudits = partial.env_audits || [];
  const apk = partial.apk;
  const ios = partial.ios;
  const isApk = Boolean(apk) || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""));
  const isIos = Boolean(ios);
  const isIosSource = String(ios?.format || "").toLowerCase() === "source";
  const isDotNetMobile = /\.NET\s*(?:MAUI|Xamarin)|\bMAUI\b|\bXamarin\b/i.test(`${review.stack || ""} ${partial.stack || ""}`);
  const isMobile = isApk || (isIos && !isIosSource) || isDotNetMobile;
  const stack = partial.stack || review.stack;
  const frameworkLabels = (apk?.framework_profile?.frameworks || []).map((item) => item.label);
  const frameworkSummary = frameworkLabels.length
    ? `${frameworkLabels.slice(0, 3).join(" · ")}${frameworkLabels.length > 3 ? ` +${frameworkLabels.length - 3}` : ""}`
    : "";
  const javaDecode = partial.apk_java_decode || null;
  const javaDecodeText = javaDecode?.status === "running"
    ? ` · Java ${Number(javaDecode.files || 0).toLocaleString()} files (${Math.round((javaDecode.elapsed_ms || 0) / 1000)}s)`
    : javaDecode?.status === "ready"
      ? ` · Java ${Number(javaDecode.files || 0).toLocaleString()} files`
      : javaDecode?.status === "failed" ? " · Java decode failed" : "";
  const languages = Object.entries(stats.by_language || {}).sort((a, b) => b[1] - a[1]).slice(0, 4);
  const auditTotal = audits.reduce((sum, audit) => sum + (audit.error ? 0 : Number(audit.total) || 0), 0);
  const auditErrors = audits.filter((audit) => audit.error);
  const auditWithFindings = audits.filter((audit) => !audit.error && Number(audit.total) > 0);
  const auditPackageCount = partial.packages?.length || 0;
  const dependencyParts = [];
  if (auditWithFindings.length) dependencyParts.push(`${auditWithFindings.length} source${auditWithFindings.length === 1 ? "" : "s"} with findings`);
  if (auditErrors.length) dependencyParts.push(`${auditErrors.length} unavailable`);
  if (auditPackageCount) dependencyParts.push(`${auditPackageCount} package source${auditPackageCount === 1 ? "" : "s"}`);
  const dependencySummary = audits.length
    ? (dependencyParts.join(" · ") || "Dependency audit complete")
    : (auditsComplete ? "No supported lockfiles" : "Waiting for lockfiles");
  const lastName = (value) => String(value || "").split("/").filter(Boolean).pop() || String(value || "");
  const artifactNames = sensitive.slice(0, 2).map((item) => lastName(item.path)).filter(Boolean).join(", ");
  const [vaultCount, setVaultCount] = useState(0);
  const [vaultCountLoaded, setVaultCountLoaded] = useState(false);
  useEffect(() => {
    let cancelled = false;
    getVault({ reviewId: review.id })
      .then((data) => {
        if (cancelled) return;
        setVaultCount(Array.isArray(data?.entries) ? data.entries.length : 0);
        setVaultCountLoaded(true);
      })
      .catch(() => {
        if (cancelled) return;
        setVaultCount(0);
        setVaultCountLoaded(true);
      });
    return () => { cancelled = true; };
  }, [review.id, review.status, review.vault_secret_count]);
  const artifactCount = sensitive.length + vaultCount;
  const artifactSummary = [
    sensitive.length ? `${artifactNames}${sensitive.length > 2 ? ` +${sensitive.length - 2} more` : ""}` : null,
    vaultCount ? `${vaultCount} vaulted` : null,
  ].filter(Boolean).join(" · ") || null;
  const defenseLabels = apk ? [
    apk.defenses?.packers?.length ? "Packer" : null,
    apk.defenses?.anti_debug ? "Anti-debug" : null,
    apk.defenses?.anti_vm ? "Anti-VM" : null,
    apk.defenses?.root_detection ? "Root detection" : null,
    (apk.defenses?.obfuscator || apk.defenses?.obfuscators?.length) ? "Obfuscation" : null,
    apk.pinning ? "Pinning" : null,
    apk.defenses?.play_integrity ? "Play Integrity" : null,
    apk.defenses?.play_installer ? "Play installer" : null,
    apk.defenses?.play_licensing ? "Play licensing" : null,
    apk.defenses?.play_signature ? "Play signature" : null,
    apk.defenses?.pairip ? "PairIP" : null,
  ].filter(Boolean) : [];
  const defenseSummary = !apk
    ? "Analyzing…"
    : defenseLabels.length
      ? `${defenseLabels.length} control${defenseLabels.length === 1 ? "" : "s"}`
      : "None detected";
  const defenseDetail = defenseLabels.length
    ? defenseLabels.join(" · ")
    : apk?.defenses?.compilers?.length
      ? `Compiler: ${apk.defenses.compilers.join(", ")}`
      : "Analysis-resistance controls";
  return (
    <div className="live-facts">
      <div className="live-facts-head">
        <div>
          <div className="eyebrow">Discovery</div>
          <h3>What we know so far</h3>
        </div>
        <span className="live-chip">Live</span>
      </div>
      <div className="fact-grid">
        <div className="fact">
          <span>Stack</span>
          <strong>{stack || "Detecting…"}</strong>
          <small>{isApk
            ? (apk ? `${String(apk.format || "apk").toUpperCase()}${frameworkSummary ? ` · ${frameworkSummary}` : ""}` : "Waiting for framework markers")
            : isIos
              ? (ios ? `${String(ios.format || "ipa").toUpperCase()}` : "Waiting for iOS package facts")
              : (partial.packages?.length ? `${partial.packages.length} package source${partial.packages.length === 1 ? "" : "s"}` : "Waiting for stack detection")}</small>
        </div>
        <div className="fact">
          <span>Source</span>
          <strong>{isMobile ? "Original package" : stats.files_scanned ? `${Number(stats.files_scanned).toLocaleString()} files` : "Waiting…"}</strong>
          <small>{isApk
            ? (apk ? `${apk.dex?.files || 0} DEX · ${apk.native_libraries || 0} native libs${javaDecodeText}` : "Waiting for package facts")
            : isIos
              ? (ios ? `${ios.component_counts?.frameworks || 0} frameworks · ${ios.component_counts?.extensions || 0} extensions` : "Waiting for package facts")
              : (stats.loc ? `${Number(stats.loc).toLocaleString()} lines` : "Waiting for file inventory")}{!isMobile && languages.length ? ` · ${languages.map(([name, lines]) => `${name} ${Number(lines).toLocaleString()}`).join(", ")}` : ""}</small>
        </div>
        {isApk ? (
          <>
            <div className="fact">
              <span>Android package</span>
              <strong>{apk?.package || "Analyzing…"}</strong>
              <small>{apk
                ? `${String(apk.format || "apk").toUpperCase()} · ${apk.version_name ? `v${apk.version_name}` : "version unknown"} · SDK ${apk.min_sdk || "?"} → ${apk.target_sdk || "?"}${Array.isArray(apk.native_abis) && apk.native_abis.length ? ` · ABI ${apk.native_abis.join(", ")}` : ""}`
                : "Waiting for manifest"}</small>
            </div>
            <div className="fact">
              <span>APK posture</span>
              <strong>{apk ? `${apk.exported_count || 0} exported · ${apk.permission_count || 0} permissions` : "Analyzing…"}</strong>
              <small>{apk
                ? `${apk.signing?.debug_certificate ? "Debug certificate" : apk.signing?.aab ? "AAB bundle" : "Signing checked"} · ${apk.dex?.secrets || 0} secret hit${apk.dex?.secrets === 1 ? "" : "s"} · ${apk.trackers?.length || 0} SDK${apk.trackers?.length === 1 ? "" : "s"}`
                : "Waiting for package posture"}</small>
            </div>
            <div className="fact">
              <span>Application defenses</span>
              <strong>{defenseSummary}</strong>
              <small>{defenseDetail}</small>
            </div>
          </>
        ) : isIos ? (
          <>
            <div className="fact">
              <span>iOS bundle</span>
              <strong>{ios?.bundle_id || "Analyzing…"}</strong>
              <small>{ios
                ? `${String(ios.format || "ipa").toUpperCase()} · ${ios.version ? `v${ios.version}` : "version unknown"} · iOS ${ios.min_os || "?"}`
                : "Waiting for Info.plist"}</small>
            </div>
            <div className="fact">
              <span>Signing</span>
              <strong>{ios ? `${ios.signing?.profile_count || 0} profile${ios.signing?.profile_count === 1 ? "" : "s"} · ${ios.signing?.encrypted ? "encrypted" : "not encrypted"}` : "Analyzing…"}</strong>
              <small>{ios
                ? `${(ios.signing?.profile_types || []).join(", ") || "profile type unknown"} · ${ios.signing?.get_task_allow ? "get-task-allow" : "debugger disabled"} · ${ios.component_counts?.secrets || 0} secret hit${ios.component_counts?.secrets === 1 ? "" : "s"}`
                : "Waiting for profile facts"}</small>
            </div>
            <div className="fact">
              <span>Application defenses</span>
              <strong>{ios?.defenses?.signals?.length ? `${ios.defenses.signals.length} control${ios.defenses.signals.length === 1 ? "" : "s"}` : ios ? "None detected" : "Analyzing…"}</strong>
              <small>{ios?.defenses?.signals?.join(" · ") || "Jailbreak, anti-debug, pinning, obfuscation"}</small>
            </div>
          </>
        ) : (
          <>
            <div className="fact">
              <span>Dependencies</span>
              <strong>{audits.length ? `${auditTotal} vulnerabilit${auditTotal === 1 ? "y" : "ies"}` : auditsComplete ? "No supported lockfiles" : "Checking…"}</strong>
              <small>{dependencySummary}</small>
            </div>
            <div className="fact">
              <span>Syntax</span>
              <strong>{syntax ? `${syntax.checked || 0} checked` : "Pending"}</strong>
              <small>{syntax ? `${syntax.failed || 0} failed · ${syntax.label || "source parsers"}` : "Waiting for source parsing"}</small>
            </div>
          </>
        )}
        <div className="fact">
          <span>Sensitive artifacts</span>
          <strong>{vaultCountLoaded ? (artifactCount ? `${artifactCount} inventoried` : "None found") : "Checking…"}</strong>
          {artifactSummary && <small>{artifactSummary}</small>}
        </div>
        {!isMobile && (
          <div className="fact">
            <span>Environment defaults</span>
            <strong>{envAudits.length ? `${envAudits.length} potential` : "None found"}</strong>
            <small>{envAudits.length
              ? `${new Set(envAudits.map((item) => item.path)).size} file(s) · values redacted · ${envAudits.slice(0, 2).map((item) => item.variable).join(", ")}`
              : (auditsComplete ? "No unsafe defaults detected" : "Waiting for environment audit")}</small>
          </div>
        )}
      </div>
    </div>
  );
}



function variableHint(name, context = null) {
  const upper = String(name || "").toUpperCase();
  const detail = context?.[name] || null;
  if (detail?.kind === "cookie") {
    if (detail.name === "helioscan_session") {
      return "Tick 'Use my current HelioScan login' below, or paste the current helioscan_session cookie value from DevTools → Network → Request Headers → Cookie.";
    }
    if (detail.kind === "review_id") {
      return "Pick a completed review that has at least one runnable HTTP PoC. A review whose PoCs are all adb/manual cannot make the target perform the injected fetch.";
    }
    return `Use the value of the ${detail.name} cookie for the authorized test account.`;
  }
  if (detail?.kind === "authorization") {
    return `Use a valid ${detail.scheme} token for the authorized test account (without the "${detail.scheme} " prefix unless the form says otherwise).`;
  }
  if (upper === "REVIEW_ID" || upper === "REVIEWID") {
    return "Use a different completed, idle review ID that has PoCs. Using the review currently under verification returns 409.";
  }
  if (upper.includes("SESSION") || upper.includes("COOKIE") || upper.includes("TOKEN")) {
    return "The value this PoC expects for this placeholder. Use a session or token from an authorized test account on the target.";
  }
  if (upper.includes("PASSWORD") || upper.includes("SECRET")) {
    return "A test credential. Never use a production secret.";
  }
  if (upper.includes("EMAIL") || upper.includes("USER")) {
    return "A test account identity.";
  }
  if (upper.includes("ID")) {
    return "An identifier from the target test environment, such as another project's or assessment's ID.";
  }
  return "A value from the target test environment. It is not present in the uploaded source.";
}

function variableLabel(name, context = null) {
  const detail = context?.[name] || null;
  if (detail?.kind === "cookie") return `${detail.name} cookie`;
  if (detail?.kind === "authorization") return `${detail.scheme} token`;
  if (detail?.kind === "header") return `${detail.name} header`;
  if (detail?.kind === "review_id") return "Review ID";
  return name.replace(/_/g, " ");
}

function AndroidRunnerBar({ reviewId, canControl = false }) {
  const [runner, setRunner] = useState(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  const load = () => getDynamicRunner(reviewId)
    .then((payload) => setRunner(payload.android || {}))
    .catch((loadError) => setError(loadError.message || "Could not load the Android runner."));

  useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [reviewId]);

  async function restart() {
    setBusy("restart");
    setError("");
    try {
      await restartAndroidHost();
      await load();
    } catch (controlError) {
      setError(controlError.message || "Could not restart the Android runner.");
    } finally {
      setBusy("");
    }
  }

  if (!runner) return null;
  const hostState = runner.instance_state || (runner.configured ? "unknown" : "not configured");
  const emulatorState = runner.ready ? "ready" : runner.booting ? "booting" : runner.idle ? "idle" : runner.configured ? "unavailable" : "not configured";
  return (
    <div className="android-runner-bar">
      <div className="android-runner-status">
        <div className="eyebrow">Android runner</div>
        <strong>{hostState}{runner.configured ? ` · emulator ${emulatorState}` : ""}</strong>
        <small>Local Docker runner</small>
        {error && <small className="error-text">{error}</small>}
      </div>
      {canControl && runner.configured && (
        <div className="android-runner-actions">
          <button type="button" className="ghost" disabled={Boolean(busy)} onClick={restart}>{busy === "restart" ? "Restarting..." : "Restart runner"}</button>
        </div>
      )}
    </div>
  );
}

function cleanTargetUrl(value) {
  const text = String(value || "").trim();
  if (!text) return "";
  return text.replace(/^(https?:\/\/)+/i, (match) => (/^https:\/\//i.test(match) ? "https://" : "http://"));
}

function useScanExpansion(items, isDefaultOpen) {
  const defaultOpenRef = useRef(isDefaultOpen);
  defaultOpenRef.current = isDefaultOpen;
  const [openMap, setOpenMap] = useState(() => {
    const next = {};
    for (const item of items || []) {
      if (item?.id) next[item.id] = Boolean(defaultOpenRef.current(item));
    }
    return next;
  });
  useEffect(() => {
    setOpenMap((current) => {
      let changed = false;
      const next = { ...current };
      for (const item of items || []) {
        if (item?.id && !(item.id in next)) {
          next[item.id] = Boolean(defaultOpenRef.current(item));
          changed = true;
        }
      }
      return changed ? next : current;
    });
  }, [items]);
  return {
    isOpen: (id) => Boolean(openMap[id]),
    setItem: (id, open) => setOpenMap((current) => (current[id] === open ? current : { ...current, [id]: open })),
    setAll: (open) => setOpenMap(() => {
      const next = {};
      for (const item of items || []) {
        if (item?.id) next[item.id] = open;
      }
      return next;
    }),
  };
}

function DynamicVerificationResults({ review, results, running, progressDone, progressTotal, currentId = null }) {
  const [filter, setFilter] = useState("all");
  const expansion = useScanExpansion(results, () => false);
  const pendingCount = results.filter((result) => result.status === "pending").length;
  const executedCount = results.length - pendingCount;
  const filters = [
    ["all", "All", results.length],
    ["confirmed", "Confirmed", results.filter((result) => result.status === "confirmed").length],
    ["inconclusive", "Inconclusive", results.filter((result) => result.status === "inconclusive").length],
    ["not_reproduced", "Not reproduced", results.filter((result) => result.status === "not_reproduced").length],
    ["pending", "Pending", pendingCount],
    ["skipped", "Skipped", results.filter((result) => result.status === "skipped").length],
    ["failed", "Failed", results.filter((result) => result.status === "failed").length],
  ].filter(([id, , count]) => ["all", "confirmed", "inconclusive", "not_reproduced"].includes(id) || count > 0);
  const visible = filter === "all" ? results : results.filter((result) => result.status === filter);
  const summarize = (result) => {
    if (result.status === "pending") return "Pending";
    const commands = Array.isArray(result.commands) ? result.commands : [];
    const steps = Array.isArray(result.steps) ? result.steps : [];
    const browserSteps = Array.isArray(result.browser_steps) ? result.browser_steps : [];
    const parts = [result.runner || "http"];
    const helperPackage = result.helper?.package_name || result.helper_spec?.package_name;
    if (helperPackage) parts.push(`helper ${helperPackage}`);
    if (commands.length) parts.push(`${commands.length} command${commands.length === 1 ? "" : "s"}`);
    if (steps.length) parts.push(`${steps.length} request step${steps.length === 1 ? "" : "s"}`);
    if (browserSteps.length) parts.push(`${browserSteps.length} browser step${browserSteps.length === 1 ? "" : "s"}`);
    if (result.response_status != null) parts.push(`HTTP ${result.response_status}`);
    return parts.join(" · ");
  };
  return (
    <div className="scan-results">
      <div className="scan-results-head">
        <div>
          <h3>Verification results</h3>
          <p>{results.length} PoC{results.length === 1 ? "" : "s"} total · {executedCount} executed · {progressDone}/{progressTotal || results.length} checked</p>
        </div>
        <div className="scan-results-controls">
          <div className="scan-filter-row">
            {filters.map(([id, label, count]) => (
              <button type="button" key={id} className={`scan-filter${filter === id ? " active" : ""}`} onClick={() => setFilter(id)}>
                {label}<span>{count}</span>
              </button>
            ))}
          </div>
          <div className="scan-expand-row">
            <button type="button" className="scan-filter" onClick={() => expansion.setAll(true)}>Expand all</button>
            <button type="button" className="scan-filter" onClick={() => expansion.setAll(false)}>Collapse all</button>
          </div>
        </div>
      </div>
      <div className="scan-module-list">
        {visible.map((result) => {
          const checking = Boolean(currentId) && result.id === currentId && result.status === "pending";
          const commands = (Array.isArray(result.commands) ? result.commands : [])
            .filter((command) => !command?.internal && !/network-unpin|ssl-unpinning/i.test(String(command?.id || "")));
          const steps = Array.isArray(result.steps) ? result.steps : [];
          const browserSteps = Array.isArray(result.browser_steps) ? result.browser_steps : [];
          const observations = Array.isArray(result.observations) ? result.observations : [];
          const helperSpec = result.helper_spec || result.helper?.spec || result.helper || null;
          const helperPackage = result.helper?.package_name || helperSpec?.package_name || "";
          const helperId = result.helper?.helper_id || "";
          const helperOperation = helperSpec?.operation || result.helper?.operation || "";
          const helperTarget = helperSpec?.target_component || helperSpec?.target_package || "";
          const helperAction = helperSpec?.action || "";
          const helperData = helperSpec?.data || "";
          const helperExtras = helperSpec?.extras && typeof helperSpec.extras === "object" ? helperSpec.extras : {};
          const helperCallbackReceived = Boolean(result.exfil || result.helper_exfil);
          const captureKind = exfilCaptureKind(result);
          const exfilLabel = exfilPanelLabel(result);
          const exfilNote = exfilPanelNote(result);
          const helperTargetLabel = helperOperation === "start_activity"
            ? (helperTarget.includes("/") ? "Entry point / launched component" : "Entry point / target package")
            : (helperTarget.includes("/") ? "Target component" : "Target package");
          const bridgeResult = result.attacker_page?.result || result.exfil?.body || null;
          const bridgePresent = bridgeResult?.bridge_present === true;
          const bridgeMethods = bridgePresent && Array.isArray(bridgeResult?.methods)
            ? [...new Set(bridgeResult.methods.filter((method) => typeof method === "string" && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(method)))]
            : [];
          const bridgeApiText = bridgeMethods.length
            ? bridgeMethods.map((method) => `DocumentBridge.${method}()`).join(", ")
            : "";
          const fullLog = [
            ...commands.map((command) => {
              const commandText = Array.isArray(command.argv) && command.argv.length
                ? formatAdbCommand(command.argv, command.kind || "")
                : command.command || command.label || "probe";
              const output = [
                String(command.stdout || "").trim(),
                command.stderr ? `[stderr]\n${String(command.stderr).trim()}` : "",
              ].filter(Boolean).join("\n").trim();
              return `$ ${commandText}${output ? `\n${output}` : ""}`;
            }),
            result.logcat_excerpt ? `--- logcat ---\n${result.logcat_excerpt}` : "",
            observations.length ? `--- helper probe ---\n${JSON.stringify(observations, null, 2)}` : "",
            result.exfil ? `--- ${captureKind === "probe_status" ? "helper callback (probe status)" : "target data"} received by HelioScan ---\n${JSON.stringify(result.exfil, null, 2)}` : "",
          ].filter(Boolean).join("\n\n");
          return (
            <details
              className={`scan-module${result.status === "confirmed" ? " confirmed" : ""}${checking ? " checking" : ""}`}
              key={result.id}
              open={expansion.isOpen(result.id)}
              onToggle={(event) => expansion.setItem(result.id, event.currentTarget.open)}
            >
              <summary>
                <span className={`scan-module-dot ${checking ? "info" : scanTone(result.status)}`} />
                <span className="scan-module-title">
                  <strong>{result.title || result.id}</strong>
                  <small>{result.id} · {checking ? "Checking now" : summarize(result)}</small>
                </span>
                <Badge tone={checking ? "info" : scanTone(result.status)}>{checking ? "checking" : statusLabel(result.status)}</Badge>
              </summary>
              <div className="scan-module-body">
                {result.reason && <p className="scan-module-reason">{result.reason}</p>}
                {(result.helper || result.helper_spec) && (
                  <div className="scan-helper">
                    <div className="scan-helper-head">
                      <strong>Attacker helper APK</strong>
                      <span>
                        {helperPackage || "helper"}
                        {helperOperation ? ` · ${helperOperation}` : ""}
                        {helperId ? ` · ${helperId}` : ""}
                      </span>
                    </div>
                    <dl className="scan-helper-grid">
                      {helperTarget && (<><dt>{helperTargetLabel}</dt><dd><code>{helperTarget}</code></dd></>)}
                      {helperAction && (<><dt>Action</dt><dd><code>{helperAction}</code></dd></>)}
                      {helperData && (<><dt>Data URI</dt><dd><code>{helperData}</code></dd></>)}
                      {bridgeApiText && (<><dt>Bridge API exercised</dt><dd><code>{bridgeApiText}</code></dd></>)}
                      {Object.keys(helperExtras).length > 0 && (
                        <><dt>Extras</dt><dd><code>{JSON.stringify(helperExtras)}</code></dd></>
                      )}
                      {result.helper?.sha256 && (<><dt>APK SHA-256</dt><dd><code>{result.helper.sha256}</code></dd></>)}
                      {result.helper?.certificate_sha256 && (
                        <><dt>Signer SHA-256</dt><dd><code>{result.helper.certificate_sha256}</code></dd></>
                      )}
                      <dt>Helper callback</dt>
                      <dd>{helperCallbackReceived ? "Received by HelioScan" : "Not received"}</dd>
                    </dl>
                    {helperOperation === "start_activity" && bridgeApiText && (
                      <p className="scan-helper-note">
                        The helper launches this entry point; the bridge API executes inside the target app&apos;s WebView after the attacker page loads.
                      </p>
                    )}
                  </div>
                )}
                {result.exfil && (
                  <div className="scan-exfil">
                    <div className="scan-exfil-head">
                      <strong>{exfilLabel}</strong>
                      <span>
                        {result.exfil.body?.helper_package || result.exfil.helper_package || helperPackage || "helper APK"}
                        {result.exfil.via === "attacker_page_webview" ? " · via attacker page in WebView" : ""}
                        {" · "}
                        {result.exfil.body?.mission_id || result.exfil.mission_id || result.id}
                        {result.exfil.received_at ? ` · received ${result.exfil.received_at}` : ""}
                      </span>
                    </div>
                    {exfilNote ? <p className="scan-helper-note">{exfilNote}</p> : null}
                    <VaultMarkedPre text={formatExfiltratedInfo(result)} />
                  </div>
                )}
                {fullLog && (
                  <details className="scan-evidence scan-check-log" open={result.status === "confirmed" && Boolean(result.helper || result.logcat_excerpt)}>
                    <summary>Check log</summary>
                    <div className="scan-live-log"><VaultMarkedPre text={fullLog} /></div>
                  </details>
                )}
                {commands.length > 0 && (
                  <details className="scan-evidence" open={result.status === "confirmed" && !steps.length && !browserSteps.length}>
                    <summary>Command output <span>{commands.length}</span></summary>
                    <ScanCommandList commands={commands} />
                  </details>
                )}
                {steps.length > 0 && (
                  <details className="scan-evidence" open={result.status === "confirmed" && !commands.length}>
                    <summary>Request steps <span>{steps.length}</span></summary>
                    <div className="scan-command-list">
                      {steps.map((step, index) => (
                        <div className="scan-command" key={step.id || index}>
                          <div className="scan-command-head">
                            <code>{step.method || "GET"} {step.target || step.path || ""}</code>
                            <Badge tone={step.canary_hit ? "danger" : step.validation === "rejected" ? "warn" : "neutral"}>
                              {step.canary_hit ? "canary hit" : step.validation === "rejected" ? "rejected" : step.response_status != null ? `HTTP ${step.response_status}` : step.error || "—"}
                            </Badge>
                          </div>
                          <VaultMarkedPre text={step.response_excerpt || step.error || "(no output)"} />
                        </div>
                      ))}
                    </div>
                  </details>
                )}
                {browserSteps.length > 0 && (
                  <details className="scan-evidence" open={result.status === "confirmed" && !commands.length && !steps.length}>
                    <summary>Browser steps <span>{browserSteps.length}</span></summary>
                    <div className="scan-command-list">
                      {browserSteps.map((step, index) => (
                        <div className="scan-command" key={index}>
                          <div className="scan-command-head">
                            <code>{step.action || "step"} {step.selector || step.url || ""}</code>
                          </div>
                          <VaultMarkedPre text={step.error || step.url || "ok"} />
                        </div>
                      ))}
                    </div>
                  </details>
                )}
                {result.logcat_excerpt && (
                  <details className="scan-evidence">
                    <summary>logcat{result.logcat_scope === "app-process" ? " (app process)" : ""}</summary>
                    <VaultMarkedPre className="triage-excerpt" text={result.logcat_excerpt} />
                  </details>
                )}
                {result.screenshot_path && (
                  <div className="scan-module-actions">
                    <a
                      className="secondary compact"
                      href={`/api/reviews/${encodeURIComponent(review.id)}/${String(result.screenshot_path).includes("browser-evidence") ? "browser-evidence" : "android-evidence"}/${encodeURIComponent(String(result.screenshot_path).split("/").pop())}`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      Screenshot
                    </a>
                  </div>
                )}
              </div>
            </details>
          );
        })}
        {!visible.length && <p className="scan-empty">No results match this filter.</p>}
      </div>
    </div>
  );
}

function DynamicVerificationPanel({ review, onStart, onCancel, canControlRunner = false, onOpenDevice = null }) {
  const dynamic = review.dynamic;
  const isAndroid = /\.(apk|aab|apks|xapk|apkm)$/i.test(review.filename || "")
    || Boolean(review.partial?.apk)
    || review.stack === "Android (APK)";
  const canOpenDevice = Boolean(onOpenDevice) && isAndroid;
  const running = ["queued", "running"].includes(dynamic?.status);
  const counts = dynamic?.counts || {};
  const [plannedResults, setPlannedResults] = useState([]);
  const dynamicResults = Array.isArray(dynamic?.results) ? dynamic.results : [];
  const progress = dynamic?.progress || null;
  const planResults = dynamicPlanResults(dynamic?.plan, { current: progress?.current });
  const planIds = new Set((Array.isArray(dynamic?.plan) ? dynamic.plan : []).map((item) => item?.id).filter(Boolean));
  const plannedForDisplay = planIds.size ? plannedResults.filter((item) => planIds.has(item.id)) : plannedResults;
  const results = mergeDynamicResults([...planResults, ...plannedForDisplay], dynamicResults);
  const runnablePocCount = results.length || plannedResults.length || 0;
  const executedCount = results.filter((result) => result.status !== "pending").length;
  const progressTotal = progress?.total || results.length || 0;
  const progressDone = progress?.completed ?? executedCount;
  const progressPct = progressTotal ? Math.min(100, Math.round((progressDone / progressTotal) * 100)) : 0;
  const missingPlaceholders = [...new Set(dynamicResults.flatMap((result) => result.missing_placeholders || []))];
  const stateChangingSkipped = dynamicResults.some((result) => /State-changing probe blocked/i.test(result.reason || ""));
  const [open, setOpen] = useState(false);
  const [showStart, setShowStart] = useState(false);
  const targetDraftKey = `helio-scan:dynamic-target:${review.id}`;
  const [target, setTarget] = useState(() => {
    try { return cleanTargetUrl(localStorage.getItem(targetDraftKey)) || dynamic?.target || ""; } catch { return dynamic?.target || ""; }
  });
  const [headersText, setHeadersText] = useState("{}");
  const [variablesText, setVariablesText] = useState("{}");
  const [allowStateChanging, setAllowStateChanging] = useState(Boolean(review.project_allow_data_mutations));
  const [androidApiLevel, setAndroidApiLevel] = useState(() => reviewAndroidApiLevel(review, 34));
  const [androidApiTouched, setAndroidApiTouched] = useState(false);
  const [androidPlan, setAndroidPlan] = useState(null);
  const [androidDeviceMode, setAndroidDeviceMode] = useState(() => review.android_scan?.device_mode === "external" ? "external" : "emulator");
  const [authorized, setAuthorized] = useState(Boolean(dynamic));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [androidRunner, setAndroidRunner] = useState(null);
  const [browserRunner, setBrowserRunner] = useState(null);
  const [pocInfo, setPocInfo] = useState(null);
  const [requiredVariables, setRequiredVariables] = useState([]);
  const [variableContext, setVariableContext] = useState({});
  const [reviewOptions, setReviewOptions] = useState([]);
  const [useCallerSession, setUseCallerSession] = useState(false);
  const [variableValues, setVariableValues] = useState({});
  const [showTestData, setShowTestData] = useState(false);

  useEffect(() => {
    if (!isAndroid) return undefined;
    let active = true;
    getAndroidScanPlan(review.id)
      .then((next) => {
        if (!active) return;
        setAndroidPlan(next);
        if (next?.external_device_required) setAndroidDeviceMode("external");
        if (!androidApiTouched && next?.recommended_api_level) setAndroidApiLevel(Number(next.recommended_api_level));
      })
      .catch(() => {});
    return () => { active = false; };
  }, [review.id, isAndroid, androidApiTouched]);

  useEffect(() => {
    if (!error) return;
    pushNotification({
      level: "error",
      title: "Dynamic verification",
      message: error,
      key: `dynamic-error:${review.id}:${error}`,
      ...reviewNotificationContext(review),
      actionLabel: "Open dynamic verification",
      tab: "dynamic",
    });
  }, [review.id, error]);

  useEffect(() => {
    if (!dynamic?.error) return;
    pushNotification({
      level: "error",
      title: "Dynamic verification",
      message: dynamic.error,
      key: `dynamic-run-error:${review.id}:${dynamic.error}`,
    });
  }, [review.id, dynamic?.error]);

  useEffect(() => {
    if (!target && dynamic?.target) setTarget(dynamic.target);
  }, [dynamic?.target]);

  useEffect(() => {
    try {
      if (target) localStorage.setItem(targetDraftKey, target);
      else localStorage.removeItem(targetDraftKey);
    } catch { /* storage may be unavailable */ }
  }, [target, targetDraftKey]);

  useEffect(() => {
    let cancelled = false;
    const load = () => {
      getDynamicRunner(review.id)
        .then((payload) => {
          if (cancelled) return;
          setAndroidRunner(payload.android);
          setBrowserRunner(payload.browser);
        })
        .catch((runnerError) => {
          if (cancelled) return;
          const detail = runnerError.message || String(runnerError);
          setAndroidRunner({ configured: false, ready: false, detail });
          setBrowserRunner({ configured: false, ready: false, detail });
        });
    };
    load();
    const timer = setInterval(load, 5000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [isAndroid, review.id, dynamic?.status]);

  useEffect(() => {
    if (!review.pocs_ready) return undefined;
    let cancelled = false;
    setPlannedResults([]);
    getFindings(review.id)
      .then((data) => {
        if (cancelled) return;
        const findings = Array.isArray(data.document?.findings) ? data.document.findings : [];
        setPlannedResults(plannedDynamicResults(findings, { android: isAndroid }));
        const runnableFindings = dynamicRunnableFindings(findings, { android: isAndroid });
        const pocs = findings.map((finding) => finding.proof_of_concept).filter(Boolean);
        const runnablePocs = runnableFindings.map((finding) => finding.proof_of_concept).filter(Boolean);
        const adb = isAndroid
          ? runnablePocs
          : runnablePocs.filter((poc) => poc.type === "adb" || (poc.type === "manual" && /\badb\s+/i.test(poc.code || "")));
        const browser = isAndroid ? [] : runnablePocs.filter((poc) => poc.type === "browser");
        const http = isAndroid ? [] : runnablePocs.filter((poc) => poc.type === "http");
        const names = new Set();
        const context = {};
        for (const poc of pocs) {
          const text = JSON.stringify({ code: poc.code || "", request: poc.request || null });
          const pattern = /<([A-Z_][A-Z0-9_]*)>|\{\{\s*([A-Z_][A-Z0-9_]*)\s*\}\}|\$\{([A-Z_][A-Z0-9_]*)\}/g;
          let match;
          while ((match = pattern.exec(text))) {
            const name = match[1] || match[2] || match[3];
            if (name && name !== "BASE_URL" && !/^REDACTED/i.test(name)) names.add(name);
          }
          const request = poc.request && typeof poc.request === "object" ? poc.request : {};
          if (typeof request.path === "string") {
            for (const item of request.path.matchAll(/<([A-Z_][A-Z0-9_]*)>/g)) {
              if (item[1] !== "BASE_URL") context[item[1]] = { kind: "review_id" };
            }
          }
          const headers = request.headers && typeof request.headers === "object" ? request.headers : {};
          for (const [header, value] of Object.entries(headers)) {
            if (typeof value !== "string") continue;
            for (const item of value.matchAll(/<([A-Z_][A-Z0-9_]*)>/g)) {
              const name = item[1];
              if (/^cookie$/i.test(header)) {
                const cookie = value.match(new RegExp(`(?:^|;\\s*)([A-Za-z0-9_.-]+)=<${name}>`));
                context[name] = cookie ? { kind: "cookie", name: cookie[1] } : { kind: "header", name: header };
              } else if (/^authorization$/i.test(header)) {
                context[name] = { kind: "authorization", scheme: String(value).split(/\s+/)[0] || "Bearer" };
              } else {
                context[name] = { kind: "header", name: header };
              }
            }
          }
          const code = String(poc.code || "");
          for (const item of code.matchAll(/Cookie:\s*([A-Za-z0-9_.-]+)=<([A-Z_][A-Z0-9_]*)>/gi)) {
            context[item[2]] = { kind: "cookie", name: item[1] };
          }
          for (const item of code.matchAll(/Authorization:\s*([A-Za-z]+)\s+<([A-Z_][A-Z0-9_]*)>/gi)) {
            context[item[2]] = { kind: "authorization", scheme: item[1] };
          }
        }
        setVariableContext(context);
        setPocInfo({
          adb: adb.length,
          browser: browser.length,
          http: http.length,
          stateChanging: runnablePocs.some((poc) => poc.safety === "state_changing"),
          adbTitles: runnableFindings.map((finding) => finding.proof_of_concept?.title || finding.title).filter(Boolean).slice(0, 12),
          httpTitles: http.map((poc) => poc.title).filter(Boolean).slice(0, 8),
        });
        setRequiredVariables([...names].sort());
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, [review.id, review.pocs_ready]);

  useEffect(() => {
    const needsReviewId = requiredVariables.some((name) => /^REVIEW_?ID$/i.test(name) || variableContext[name]?.kind === "review_id");
    if (!needsReviewId) return undefined;
    let cancelled = false;
    listReviews()
      .then((items) => {
        if (cancelled) return;
        const options = items
          .filter((item) => item.status === "completed" && item.pocs_ready)
          .sort((a, b) => {
            const sameProject = Number(b.project_id === review.project_id) - Number(a.project_id === review.project_id);
            if (sameProject) return sameProject;
            return String(b.created_at || "").localeCompare(String(a.created_at || ""));
          });
        setReviewOptions(options);
      })
      .catch(() => {});
    return () => { cancelled = true; };
  }, [requiredVariables, variableContext, review.project_id]);

  function addMissingVariables() {
    setShowTestData(true);
    setVariableValues((current) => {
      const next = { ...current };
      for (const name of missingPlaceholders) {
        if (!(name in next)) next[name] = "";
      }
      return next;
    });
    setOpen(true);
  }

  async function startVerification() {
    setError("");
    if (!authorized) {
      setError("Confirm that you have written authorization to test the target.");
      return false;
    }
    let headers;
    let variables;
    try {
      headers = JSON.parse(headersText || "{}");
    } catch {
      setError("Default headers must be valid JSON.");
      return;
    }
    try {
      variables = JSON.parse(variablesText || "{}");
    } catch {
      setError("Variables must be valid JSON.");
      return;
    }
    for (const [name, value] of Object.entries(variableValues || {})) {
      if (String(value ?? "").trim() !== "") variables[name] = value;
    }
    if (isAndroid) {
      headers = {};
      variables = {};
    }
    if (!isAndroid && !cleanTargetUrl(target)) {
      setError("Enter the authorized target URL.");
      return;
    }
    setBusy(true);
    try {
      await onStart(review.id, {
        target: isAndroid ? "" : cleanTargetUrl(target),
        headers,
        variables,
        allow_state_changing: allowStateChanging,
        authorization: true,
        use_caller_session: Boolean(useCallerSession) && !isAndroid,
        max_requests: 100,
        ...(isAndroid ? {
          api_level: androidApiLevel,
          device_mode: androidDeviceMode,
          use_installed_app: androidDeviceMode === "external",
        } : {}),
      });
      if (canOpenDevice) onOpenDevice();
      setOpen(false);
    } catch (startError) {
      setError(startError.message || String(startError));
      return false;
    } finally {
      setBusy(false);
    }
    return true;
  }

  async function submit(event) {
    event.preventDefault();
    await startVerification();
  }

  const statusTone = dynamic?.status === "completed"
    ? "success"
    : dynamic?.status === "failed"
      ? "danger"
      : dynamic?.status === "cancelled"
        ? "neutral"
        : "info";

  return (
    <div className="scan-page dynamic-panel">
      <ScanHero
        eyebrow="Dynamic verification"
        title={isAndroid ? "Verify Android findings" : "Verify findings against a target"}
        description={isAndroid
          ? "Execute the generated adb PoCs against the local AOSP emulator, with device permissions and API level handled in one start window."
          : "Execute the generated HTTP and browser PoCs against an authorized target."}
        status={dynamic?.status}
        actions={(
          <div className="scan-actions">
            {running ? (
              <button type="button" className="secondary compact" onClick={() => onCancel(review.id)}>
                Cancel verification
              </button>
            ) : (
              <>
                {(dynamic || review.pocs_ready) && (
                  <button
                    type="button"
                    className="primary compact"
                    onClick={isAndroid ? () => setShowStart(true) : (open ? startVerification : () => setOpen(true))}
                    disabled={busy || review.status !== "completed"}
                    title={review.status !== "completed" ? `Review is ${review.status || "not complete"}; wait for it to finish before dynamic verification.` : "Run dynamic verification"}
                  >
                    {busy ? "Starting..." : isAndroid ? "Run verification" : open ? "Run verification" : "Configure & run"}
                  </button>
                )}
                {!isAndroid && (dynamic || review.pocs_ready) && (
                  <button type="button" className="secondary compact" onClick={() => setOpen((value) => !value)}>
                    {open ? "Hide configuration" : "Configure"}
                  </button>
                )}
              </>
            )}
            {canOpenDevice && (
              <button type="button" className="secondary compact" onClick={onOpenDevice}>
                Open device
              </button>
            )}
            {review.dynamic_ready && (
              <a className="secondary compact" href={dynamicEvidenceUrl(review.id)}>Download evidence</a>
            )}
          </div>
        )}
      >
        <ScanStats items={[
          { label: "Confirmed", value: counts.confirmed || 0, tone: "danger", hint: "reproduced" },
          { label: "Not reproduced", value: counts.not_reproduced || 0, hint: "blocked" },
          { label: "Inconclusive", value: counts.inconclusive || 0, tone: "warn", hint: "needs review" },
          { label: "PoCs", value: runnablePocCount, hint: "runnable" },
          { label: "Progress", value: progressTotal ? `${progressDone}/${progressTotal}` : (results.length || "—"), hint: dynamic?.completed_at ? new Date(dynamic.completed_at).toLocaleString() : "not run" },
        ]} />
      </ScanHero>

      <p className="note" style={{ marginTop: 0 }}>
        This review ID: <code>{review.id}</code>{" "}
        <button type="button" className="link-button" onClick={() => navigator.clipboard?.writeText(review.id)}>Copy</button>
      </p>

      {!review.pocs_ready && !dynamic && (
        <div className="alert info">
          {review.enrich === false
            ? "Enrichment was disabled for this review. Start a new review with remediation and PoC generation enabled."
            : isAndroid
              ? "This review has no Android PoCs. Rerun the review with enrichment enabled; verification only executes structured adb PoCs."
              : "This review has no HTTP PoCs. Rerun the review with enrichment enabled; verification only executes generated HTTP PoCs."}
        </div>
      )}

      {!dynamic && results.length > 0 && (
        <DynamicVerificationResults
          review={review}
          results={results}
          running={false}
          progressDone={0}
          progressTotal={results.length}
        />
      )}

      {!isAndroid && browserRunner?.configured && (
        <div className={`alert ${browserRunner.ready || browserRunner.idle ? "info" : "warn"}`}>
          <strong>{browserRunner.ready ? "Browser runner ready" : browserRunner.idle ? "Browser runner idle" : "Browser runner unavailable"}.</strong>{" "}
          {browserRunner.detail}
        </div>
      )}

      {dynamic && (
        <>
          <p className="note">
            Target: <code>{dynamic.target}</code>
            {dynamic.completed_at ? ` · Last run ${new Date(dynamic.completed_at).toLocaleString()}` : ""}
          </p>
          {running && (
            <div className="dynamic-progress">
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${progressPct}%` }} />
              </div>
              <div className="progress-label">
                {progress?.current
                  ? `Checking ${progress.current.id} — ${progress.current.title}`
                  : `${progressDone} of ${progressTotal} PoCs checked`}
              </div>
            </div>
          )}
          {results.length > 0 && (
            <DynamicVerificationResults
              review={review}
              results={results}
              running={running}
              progressDone={progressDone}
              progressTotal={progressTotal}
              currentId={running ? progress?.current?.id || null : null}
            />
          )}
          {missingPlaceholders.length > 0 && (
            <div className="alert warn">
              <strong>Some probes were skipped because they need test data.</strong>
              <p>
                {isAndroid
                  ? `The APK does not contain values for ${missingPlaceholders.map((name) => `<${name}>`).join(", ")}. Those probes were skipped; no manual value entry is needed for Android device verification.`
                  : `The source does not provide ${missingPlaceholders.map((name) => `<${name}>`).join(", ")}. Add values under “Provide test data” if you have them, or leave this skipped.`}
              </p>
              {!isAndroid && (
                <button type="button" className="secondary" onClick={addMissingVariables}>
                  Provide test data
                </button>
              )}
            </div>
          )}
          {stateChangingSkipped && (
            <div className="alert warn">
              <strong>Some probes require state-changing verification.</strong>
              <p>Enable “Allow state-changing probes” and run again. Use a test account and restore the environment afterward.</p>
              <button
                type="button"
                className="secondary"
                onClick={() => {
                  setAllowStateChanging(true);
                  setOpen(true);
                }}
              >
                Enable state-changing probes
              </button>
            </div>
          )}
        </>
      )}


      {!isAndroid && open && (dynamic || review.pocs_ready) && (
        <form className="dynamic-form" onSubmit={submit}>
          {!isAndroid && (
            <label>
              <span>Target URL</span>
              <input
                type="url"
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                onBlur={() => setTarget((value) => cleanTargetUrl(value))}
                placeholder="https://staging.example.com"
                disabled={busy || running}
                required
              />
            </label>
          )}

          {isAndroid && pocInfo && (
            <div className="alert info">
              <strong>{pocInfo.adb > 0 ? `${pocInfo.adb} automated adb PoC${pocInfo.adb === 1 ? "" : "s"} ready.` : "No automated adb PoCs were generated."}</strong>{" "}
              {pocInfo.adb > 0
                ? "The emulator installs the package and runs the generated adb commands. No headers or variables are needed."
                : "Only manual PoCs are available for this review; dynamic verification will skip them."}
              {pocInfo.stateChanging
                ? " Some PoCs launch exported components and require state-changing opt-in below."
                : ""}
              {pocInfo.adbTitles?.length > 0 && (
                <ul className="clean-list" style={{ marginTop: 8 }}>
                  {pocInfo.adbTitles.map((title) => <li key={title}>{title}</li>)}
                </ul>
              )}
            </div>
          )}

          {!isAndroid && requiredVariables.length > 0 && (
            <div className="alert warn">
              <strong>This PoC needs test data from the target environment.</strong>
              <p>
                The uploaded source does not contain values for {requiredVariables.map((name) => `<${name}>`).join(", ")}.
                If you leave them blank, only the PoCs that need them are skipped; the rest still run.
              </p>
              <p className="note">Current review: <code>{review.id}</code> ({review.project || review.filename || "no project"}).</p>
              {pocInfo?.httpTitles?.length > 0 && (
                <p className="note">{pocInfo.httpTitles.join(" · ")}</p>
              )}
              <details
                className="advanced-json"
                open={showTestData}
                onToggle={(event) => setShowTestData(event.currentTarget.open)}
              >
                <summary>Provide test data (optional)</summary>
                <div className="dynamic-grid">
                  {requiredVariables.map((name) => {
                    const detail = variableContext[name] || null;
                    const isReviewId = detail?.kind === "review_id" || /^REVIEW_?ID$/i.test(name);
                    const isCookie = detail?.kind === "cookie";
                    const targetHost = (() => {
                      try { return new URL(target).host.toLowerCase(); } catch { return ""; }
                    })();
                    const isHelioScanTarget = Boolean(targetHost) && targetHost === window.location.host.toLowerCase();
                    const useReviewPicker = isReviewId && isHelioScanTarget;
                    const isHelioScanSession = isCookie && isHelioScanTarget && detail.name === "helioscan_session";
                    const usingCurrent = isHelioScanSession && useCallerSession;
                    return (
                      <div key={name} className="dynamic-field">
                        <span>{variableLabel(name, variableContext)}</span>
                        {useReviewPicker && reviewOptions.length > 0 ? (
                          <details className="review-picker">
                            <summary>
                              {variableValues[name]
                                ? (() => {
                                    const selected = reviewOptions.find((option) => option.id === variableValues[name]);
                                    return selected
                                      ? `${selected.project || selected.filename || "Review"} — ${selected.id}`
                                      : variableValues[name];
                                  })()
                                : "Select a completed review with PoCs…"}
                            </summary>
                            <div className="review-picker-list">
                              {reviewOptions.map((option) => {
                                const disabled = option.id === review.id;
                                return (
                                  <button
                                    type="button"
                                    key={option.id}
                                    className={`review-picker-option${option.id === variableValues[name] ? " selected" : ""}`}
                                    disabled={disabled || busy || running}
                                    onClick={(event) => {
                                      if (disabled) return;
                                      setVariableValues((current) => ({ ...current, [name]: option.id }));
                                      const details = event.currentTarget.closest("details");
                                      if (details) details.open = false;
                                    }}
                                  >
                                    <strong>{option.project || option.filename || "Review"}</strong>
                                    <span>{option.id}</span>
                                    {disabled && <small>This review — choose another</small>}
                                  </button>
                                );
                              })}
                            </div>
                          </details>
                        ) : (
                          <input
                            value={variableValues[name] || ""}
                            onChange={(event) => setVariableValues((current) => ({ ...current, [name]: event.target.value }))}
                            placeholder={usingCurrent ? "Using your current HelioScan helioscan_session" : isCookie ? `Paste the ${detail.name} cookie value` : isReviewId ? "Paste the full review UUID, e.g. 9818e4db-072f-4d00-ac87-dc748eab4759" : `Value for <${name}>`}
                            disabled={busy || running || usingCurrent}
                          />
                        )}
                        {isReviewId && (variableValues[name] || "").trim() && (
                          <small className="note">Selected review ID: <code>{variableValues[name]}</code></small>
                        )}
                        {isHelioScanSession && (
                          <label className="inline-check">
                            <input
                              type="checkbox"
                              checked={useCallerSession}
                              onChange={(event) => setUseCallerSession(event.target.checked)}
                              disabled={busy || running}
                            />
                            <span>Use my current HelioScan login for helioscan_session (this HelioScan target only)</span>
                          </label>
                        )}
                        <small className="note">{variableHint(name, variableContext)}</small>
                      </div>
                    );
                  })}
                </div>
              </details>
            </div>
          )}


          {!isAndroid && (
            <details className="advanced-json">
              <summary>Advanced: raw headers and variables</summary>
              <div className="dynamic-grid">
                <label>
                  <span>Default headers (JSON)</span>
                  <textarea
                    value={headersText}
                    onChange={(event) => setHeadersText(event.target.value)}
                    placeholder={'{"Authorization":"Bearer <TOKEN>"}'}
                    disabled={busy || running}
                    rows={4}
                  />
                </label>
                <label>
                  <span>Variables (JSON)</span>
                  <textarea
                    value={variablesText}
                    onChange={(event) => setVariablesText(event.target.value)}
                    placeholder={'{"TOKEN":"...","TENANT_A_TOKEN":"...","TENANT_B_TOKEN":"..."}'}
                    disabled={busy || running}
                    rows={4}
                  />
                </label>
              </div>
            </details>
          )}
          <label className="inline-check">
            <input
              type="checkbox"
              checked={allowStateChanging}
              onChange={(event) => setAllowStateChanging(event.target.checked)}
              disabled={busy || running}
            />
            <span>{isAndroid
              ? "Allow state-changing adb probes (launch activities, start services, send broadcasts). The package is uninstalled afterward."
              : "Allow state-changing probes (POST/PUT/PATCH/DELETE). Cleanup steps run afterward when configured."}</span>
          </label>
          <label className="inline-check">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(event) => setAuthorized(event.target.checked)}
              disabled={busy || running}
            />
            <span>I have written authorization to test this target.</span>
          </label>
          <div className="dynamic-actions">
            <button type="submit" className="primary" disabled={busy || running || !authorized}>
              {busy ? "Starting..." : "Start verification"}
            </button>
          </div>
        </form>
      )}

      {isAndroid && showStart && (dynamic || review.pocs_ready) && (
        <div
          className="admin-overlay"
          role="dialog"
          aria-modal="true"
          aria-label="Start dynamic verification"
          onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) setShowStart(false); }}
        >
          <form
            className="admin-panel scan-start-dialog"
            onSubmit={async (event) => {
              event.preventDefault();
              if (await startVerification()) setShowStart(false);
            }}
          >
            <div className="admin-head">
              <div>
                <div className="eyebrow">Dynamic verification</div>
                <h2>Start verification</h2>
              </div>
              <button type="button" className="ghost compact" onClick={() => setShowStart(false)} disabled={busy} aria-label="Close">×</button>
            </div>
            {error && <div className="alert error">{error}</div>}
            <p className="note">
              Run the generated adb PoCs against <strong>{review.app_name || review.project || review.filename || "this review"}</strong>.
              The emulator installs the package, runs the probes, and removes the package afterward.
            </p>
            {pocInfo && (
              <div className="alert info">
                <strong>{pocInfo.adb} automated adb PoC{pocInfo.adb === 1 ? "" : "s"} ready.</strong>{" "}
                {pocInfo.stateChanging ? "Some PoCs launch exported components and require state-changing probes." : "All selected PoCs are read-only."}
              </div>
            )}
            {androidRunner && (
              <div className={`alert ${androidRunner.ready || androidRunner.idle || androidRunner.booting ? "info" : "warn"}`}>
                <strong>{androidRunner.ready ? "Android runner ready" : androidRunner.booting ? "Android runner booting" : androidRunner.idle ? "Android runner idle" : "Android runner unavailable"}.</strong>{" "}
                {androidRunner.ready || androidRunner.booting
                  ? androidDeviceMode === "external"
                    ? "The configured external device will be used at the API level it reports."
                    : `The AOSP emulator is configured for API ${androidApiLevel}.`
                  : androidRunner.idle
                    ? "The runner will start when verification begins."
                    : isAndroid && /Not an Android package/i.test(String(androidRunner.detail || ""))
                      ? "The Android runner will start when verification begins."
                      : androidRunner.detail || "Check the Android runner configuration before starting."}
              </div>
            )}
            <label className="settings-check">
              <span>
                <strong>Android API level</strong>
                <small>Choose the emulator image for this verification. Older API levels may cold boot instead of using a snapshot.</small>
              </span>
              <select
                value={androidApiLevel}
                disabled={busy || androidDeviceMode === "external"}
                onChange={(event) => {
                  setAndroidApiTouched(true);
                  setAndroidApiLevel(Number(event.target.value));
                }}
                style={{ marginLeft: "auto", minWidth: 110 }}
              >
                {(androidPlan?.arm_translation_required ? (androidPlan.arm_translation_api_levels || [30, 32, 34, 35]) : ANDROID_API_LEVELS).map((level) => (
                  <option key={level} value={level}>API {level}</option>
                ))}
              </select>
            </label>
            <label className="settings-check">
              <span>
                <strong>Device mode</strong>
                <small>Use the local AOSP emulator, or an external device with the app already installed.</small>
              </span>
              <select value={androidDeviceMode} onChange={(event) => setAndroidDeviceMode(event.target.value)} disabled={busy} style={{ marginLeft: "auto", minWidth: 170 }}>
                <option value="emulator">Local AOSP emulator</option>
                <option value="external">External device (installed app)</option>
              </select>
            </label>
            {androidPlan?.external_device_required ? (
              <p className="alert warn">{androidPlan.emulator_reason}</p>
            ) : androidPlan?.arm_translation_required ? (
              <p className="note">
                This package is ARM-only. AOSP ARM translation is available at API {((androidPlan.arm_translation_api_levels || [30, 32, 34, 35]).join(", "))}.
              </p>
            ) : null}
            <label className="settings-check">
              <input
                type="checkbox"
                checked={allowStateChanging}
                disabled={busy}
                onChange={(event) => setAllowStateChanging(event.target.checked)}
              />
              <span>
                <strong>Allow state-changing probes</strong>
                <small>Launch activities, start services, send broadcasts, and change app state. The package is uninstalled afterward.</small>
              </span>
            </label>
            <label className="settings-check">
              <input
                type="checkbox"
                checked={authorized}
                disabled={busy}
                onChange={(event) => setAuthorized(event.target.checked)}
              />
              <span>
                <strong>I have written authorization to test this target</strong>
                <small>Only run this against an environment you are authorized to test.</small>
              </span>
            </label>
            <div className="review-actions scan-start-actions">
              <button type="button" className="secondary" onClick={() => setShowStart(false)} disabled={busy}>Cancel</button>
              {canOpenDevice && (
                <button type="button" className="secondary" onClick={onOpenDevice} disabled={busy}>
                  Open device
                </button>
              )}
              <button type="submit" className="primary" disabled={busy || !authorized}>
                {busy ? "Starting..." : "Start verification"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

function LoginPanel({ onLogin, branding = DEFAULT_BRANDING }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await onLogin(email, password);
    } catch (loginError) {
      setError(loginError.message || "Login failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="login-shell">
      <div className="login-card">
        <BrandMark branding={branding} />
        <div className="eyebrow">Protected workspace</div>
        <h1>Sign in to {branding.brand_name}</h1>
        {branding.tagline && <p className="brand-tagline">{branding.tagline}</p>}
        <p>Use the account created by your administrator.</p>
        <form onSubmit={submit}>
          <label>
            <span>Email</span>
            <input type="email" autoFocus value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@example.com" autoComplete="username" />
          </label>
          <label>
            <span>Password</span>
            <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="Password" autoComplete="current-password" />
          </label>
          {error && <div className="alert error">{error}</div>}
          <button type="submit" className="primary" disabled={busy || !email || !password}>
            {busy ? "Signing in..." : "Sign in"}
          </button>
        </form>
      </div>
    </section>
  );
}

function SetupPanel({ onSetup, branding = DEFAULT_BRANDING }) {
  const [workspaceName, setWorkspaceName] = useState(branding.brand_name || "Helio Scan");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const mismatch = Boolean(confirmPassword) && password !== confirmPassword;
  const canSubmit = Boolean(setupToken.trim() && workspaceName.trim() && name.trim() && email.trim() && password && confirmPassword && !mismatch);

  async function submit(event) {
    event.preventDefault();
    if (mismatch) {
      setError("Passwords do not match.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onSetup({ workspace_name: workspaceName.trim(), name, email, password, setup_token: setupToken.trim() });
    } catch (setupError) {
      setError(setupError.message || "Setup failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="login-shell">
      <div className="login-card setup-card">
        <BrandMark branding={branding} />
        <div className="eyebrow">First run</div>
        <h1>Set up {branding.brand_name}</h1>
        {branding.tagline && <p className="brand-tagline">{branding.tagline}</p>}
        <p className="setup-notice">
          This creates the workspace and the first administrator. After this step, the setup endpoint is permanently disabled.
          Only test systems you are authorized to assess.
        </p>
        <form onSubmit={submit}>
          <label>
            <span>Setup token</span>
            <input value={setupToken} onChange={(event) => setSetupToken(event.target.value)} placeholder="Token from SETUP_TOKEN or the setup-token file" autoComplete="off" spellCheck={false} />
          </label>
          <p className="settings-hint">Find the generated token in <code>data/setup-token</code> inside the data volume (mode 0600), or set <code>SETUP_TOKEN</code> in the environment. It is not printed to logs.</p>
          <label>
            <span>Workspace name</span>
            <input value={workspaceName} onChange={(event) => setWorkspaceName(event.target.value)} placeholder="Helio Scan" maxLength={120} autoComplete="organization" />
          </label>
          <label>
            <span>Administrator name</span>
            <input value={name} onChange={(event) => setName(event.target.value)} placeholder="Your name" autoComplete="name" />
          </label>
          <label>
            <span>Email</span>
            <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} placeholder="you@example.com" autoComplete="email" />
          </label>
          <label>
            <span>Password</span>
            <input type="password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder="At least 12 characters" autoComplete="new-password" />
          </label>
          <label>
            <span>Confirm password</span>
            <input type="password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} placeholder="Repeat the password" autoComplete="new-password" />
          </label>
          <p className="settings-hint">Use at least 12 characters with uppercase, lowercase, a number, and a symbol.</p>
          {(error || mismatch) && <div className="alert error">{mismatch ? "Passwords do not match." : error}</div>}
          <button type="submit" className="primary" disabled={busy || !canSubmit}>
            {busy ? "Creating workspace..." : "Create workspace"}
          </button>
        </form>
      </div>
    </section>
  );
}

const FRIDA_SCRIPTS = [
  ["bypass.js", "Root/emulator/debugger bypass"],
  ["pairipfix.js", "Pairip installer + license hooks"],
  ["method_tamper.js", "Client-side PIN/auth tamper"],
  ["ssl-unpinning.js", "SSL unpinning (Java + native)"],
  ["api_calls.js", "API/OkHttp capture"],
  ["auth_token.js", "Auth token capture"],
  ["storage.js", "Storage inspection"],
  ["logging.js", "Logging hooks"],
  ["webview.js", "WebView hooks"],
  ["library_load.js", "Library-load hooks"],
  ["native_hooks.js", "Native hooks"],
  ["java_hooks.js", "Java auth hooks"],
  ["pending_intents.js", "Pending intents"],
  ["crypto.js", "Crypto hooks"],
  ["telephony.js", "Telephony identifiers"],
];

const FRIDA_SCRIPT_ITEMS = FRIDA_SCRIPTS.map(([name, label]) => ({
  name,
  label,
  source: "builtin",
  path: `/app/frida/${name}`,
}));

function mergeFridaScripts(remote = []) {
  const map = new Map(FRIDA_SCRIPT_ITEMS.map((item) => [item.name, { ...item }]));
  for (const entry of Array.isArray(remote) ? remote : []) {
    const name = String(typeof entry === "string" ? entry : entry?.name || "").trim();
    if (!name || !/\.js$/i.test(name)) continue;
    const existing = map.get(name);
    const source = existing?.source || (entry?.source === "uploaded" ? "uploaded" : "builtin");
    map.set(name, {
      name,
      label: existing?.label || (source === "uploaded" ? "Uploaded payload" : name.replace(/\.js$/i, "")),
      source,
      path: entry?.path || existing?.path || (source === "uploaded" ? `/data/frida-payloads/${name}` : `/app/frida/${name}`),
      size: Number(entry?.size) || existing?.size || 0,
    });
  }
  return [...map.values()].sort((a, b) => (a.source === b.source ? a.name.localeCompare(b.name) : a.source === "builtin" ? -1 : 1));
}

// Add your own slash commands here. Each step is either:
//   { kind: "exec", command: "..." }  -> runner container
//   { kind: "adb",  command: "..." }  -> device shell
// Placeholders: ${package}, ${apk}, ${runnerCwd}, ${deviceCwd}.
const DEVICE_SLASH_TEMPLATES = [
  {
    name: "permissions",
    aliases: ["perms"],
    usage: "/permissions [package] [--apk <path>]",
    description: "Dump APK manifest permissions and installed runtime grants.",
    required: ["package"],
    steps: [
      { kind: "exec", command: "aapt dump permissions ${apk}" },
      { kind: "adb", command: "adb shell dumpsys package ${package} | grep -i permission" },
    ],
  },
];

const DEVICE_SLASH_COMMANDS = [
  { name: "help", aliases: ["?"], usage: "/help", description: "Show terminal shortcuts and examples." },
  { name: "attack", aliases: [], usage: "/attack <action>", description: "Run root, unroot, Frida, unpin, components, or fuzzing actions." },
  { name: "bypass", aliases: ["frida", "run"], usage: "/bypass [package] [seconds]", description: "Run bypass.js against the app." },
  { name: "enumerate", aliases: ["enum", "recon"], usage: "/enumerate [query]", description: "Device, foreground app, and installed package overview." },
  { name: "modules", aliases: [], usage: "/modules", description: "List every Android check module." },
  { name: "module", aliases: [], usage: "/module <id|name> [--state-changing]", description: "Run one Android check module." },
  { name: "module-status", aliases: ["module-result"], usage: "/module-status [id]", description: "Show module progress or results." },
  { name: "apps", aliases: ["packages", "pkgs"], usage: "/apps [filter] [--system]", description: "List installed applications." },
  { name: "components", aliases: ["component"], usage: "/components", description: "List exported components for the selected app." },
  { name: "files", aliases: ["appfiles"], usage: "/files [package]", description: "List the app data directory." },
  { name: "network", aliases: ["net", "netinfo"], usage: "/network", description: "Show interfaces, routes, DNS, proxy, and listeners." },
  { name: "device", aliases: ["device-info", "deviceinfo"], usage: "/device", description: "Show build, ABI, SELinux, and root posture." },
  { name: "proxy", aliases: [], usage: "/proxy <host:port>", description: "Set the device HTTP proxy." },
  { name: "ca", aliases: [], usage: "/ca", description: "Install the HelioScan proxy CA." },
  { name: "root", aliases: [], usage: "/root", description: "Start a root session on a rootable emulator." },
  { name: "unroot", aliases: [], usage: "/unroot", description: "Stop the root session." },
  { name: "unpin", aliases: [], usage: "/unpin [package]", description: "Run the SSL unpinning Frida chain." },
  { name: "frida-on", aliases: ["frida-start"], usage: "/frida-on", description: "Start frida-server on the device." },
  { name: "frida-off", aliases: ["frida-stop"], usage: "/frida-off", description: "Stop frida-server on the device." },
  { name: "scripts", aliases: ["list"], usage: "/scripts", description: "List built-in Frida scripts." },
  { name: "payloads", aliases: ["uploaded-scripts"], usage: "/payloads", description: "List built-in and uploaded Frida scripts." },
  { name: "chain", aliases: [], usage: "/chain <pkg> <script>...", description: "Run several Frida scripts in order." },
  { name: "stop", aliases: ["kill"], usage: "/stop [package]", description: "Stop the current Frida script session." },
  { name: "log", aliases: [], usage: "/log", description: "Refresh the current Frida script log." },
  { name: "tools", aliases: ["toolbox"], usage: "/tools", description: "List runner tools such as aapt, apktool, jadx, and Frida." },
  { name: "running", aliases: ["ps-apps"], usage: "/running", description: "List running app processes." },
  { name: "foreground", aliases: ["fg"], usage: "/foreground", description: "Show the current foreground activity." },
  { name: "ps", aliases: ["apps-ps"], usage: "/ps", description: "List processes through frida-ps." },
  { name: "labels", aliases: ["label"], usage: "/labels [query]", description: "Search installed app labels; pulls APKs and is slower." },
  { name: "use", aliases: ["select"], usage: "/use <package>", description: "Select the package used by /bypass and /unpin." },
  { name: "history", aliases: [], usage: "/history", description: "Show recent terminal activity." },
  { name: "activity", aliases: [], usage: "/activity", description: "Reload the activity log." },
  { name: "clear-history", aliases: ["activity-clear"], usage: "/clear-history", description: "Clear the device activity log." },
];

function DeviceTerminal({
  ready,
  onAdb,
  onExec,
  onCleanApps = null,
  onRoot,
  onUnroot,
  onProxy,
  onCa,
  onUploadCa = null,
  onFrida,
  onListFridaScripts = null,
  onUploadFridaScript = null,
  onFridaChain = null,
  onFridaStop = null,
  rooted = false,
  fridaReady = false,
  proxy = null,
  installAction = null,
  installFileAction = null,
  onPull = null,
  fileUrl = null,
  onSetProxy = null,
  mitm = null,
  onUnpin = null,
  onUnpinStop = null,
  onUnpinLog = null,
  onMitmLog = null,
  unpin = null,
  onScanComponents = null,
  onLaunchComponent = null,
  onFuzzComponents = null,
  activityApi = null,
  componentsCacheKey = null,
  onModule = null,
  onModuleStatus = null,
  defaultPackage = "",
  defaultRunnerCwd = "/app",
}) {
  const [command, setCommand] = useState("");
  const [slashIndex, setSlashIndex] = useState(0);
  const [slashDismissed, setSlashDismissed] = useState(false);
  const commandInputRef = useRef(null);
  const [history, setHistory] = useState([]);
  const [commands, setCommands] = useState([]);
  const [historyIndex, setHistoryIndex] = useState(-1);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [caNotice, setCaNotice] = useState("");
  const caInputRef = useRef(null);
  const installFileRef = useRef(null);
  const [proxyAddress, setProxyAddress] = useState(proxy || mitm?.address || "10.0.2.2:8888");
  const [deviceCwd, setDeviceCwd] = useState("/");
  const [runnerCwd, setRunnerCwd] = useState(defaultRunnerCwd);

  useEffect(() => {
    if (proxy) setProxyAddress(proxy);
    else if (mitm?.address) setProxyAddress(mitm.address);
  }, [proxy, mitm?.address]);
  const [pullPath, setPullPath] = useState("");
  const [pullBusy, setPullBusy] = useState(false);
  const [pullResult, setPullResult] = useState(null);
  const [pullError, setPullError] = useState("");
  const [components, setComponents] = useState(() => {
    if (!componentsCacheKey) return null;
    try { return JSON.parse(localStorage.getItem(`helioscan.components.${componentsCacheKey}`) || "null"); } catch { return null; }
  });
  const [componentsBusy, setComponentsBusy] = useState(false);
  const [componentsNotice, setComponentsNotice] = useState("");
  const [componentFilter, setComponentFilter] = useState("");
  const [selectedComponent, setSelectedComponent] = useState("");
  const [fuzzKind, setFuzzKind] = useState("activity");
  const [mitmLive, setMitmLive] = useState(false);
  const [mitmNoise, setMitmNoise] = useState(false);
  useEffect(() => {
    if (!componentsCacheKey) return;
    try {
      if (components) localStorage.setItem(`helioscan.components.${componentsCacheKey}`, JSON.stringify(components));
      else localStorage.removeItem(`helioscan.components.${componentsCacheKey}`);
    } catch { /* ignore storage quota */ }
  }, [components, componentsCacheKey]);
  useEffect(() => {
    if (!componentsCacheKey) { setComponents(null); return; }
    try { setComponents(JSON.parse(localStorage.getItem(`helioscan.components.${componentsCacheKey}`) || "null")); } catch { setComponents(null); }
    setSelectedComponent("");
    setComponentFilter("");
  }, [componentsCacheKey]);
  const onMitmLogRef = useRef(onMitmLog);
  useEffect(() => { onMitmLogRef.current = onMitmLog; }, [onMitmLog]);
  useEffect(() => {
    if (!mitmLive || !onMitmLogRef.current) return undefined;
    let active = true;
    const tick = async () => {
      try {
        const result = await onMitmLogRef.current({ includeNoise: mitmNoise });
        if (!active) return;
        setHistory((current) => {
          const rest = current.filter((item) => item.command !== "mitm log (live)");
          return [{ command: "mitm log (live)", stdout: (result.lines || []).join("\n"), stderr: "", exit_code: 0 }, ...rest].slice(0, 20);
        });
      } catch { /* keep the last view */ }
    };
    tick();
    const timer = setInterval(tick, 2000);
    return () => { active = false; clearInterval(timer); };
  }, [mitmLive, mitmNoise]);
  const [fridaScript, setFridaScript] = useState("bypass.js");
  const [fridaPackage, setFridaPackage] = useState(defaultPackage || "");
  const [fridaDuration, setFridaDuration] = useState(300);
  const [fridaMode, setFridaMode] = useState("single");
  const [fridaLogPath, setFridaLogPath] = useState("");
  const [fridaLog, setFridaLog] = useState("");
  const [fridaBusy, setFridaBusy] = useState(false);
  const [fridaScripts, setFridaScripts] = useState(FRIDA_SCRIPT_ITEMS);
  const [fridaScriptsBusy, setFridaScriptsBusy] = useState(false);
  const [fridaChain, setFridaChain] = useState([]);
  const [fridaChainPick, setFridaChainPick] = useState(FRIDA_SCRIPT_ITEMS[0]?.name || "bypass.js");
  const [fridaChainBusy, setFridaChainBusy] = useState(false);
  const [fridaUploadBusy, setFridaUploadBusy] = useState(false);
  const [fridaRunLabel, setFridaRunLabel] = useState("bypass.js");
  const [fridaNotice, setFridaNotice] = useState("");
  const listFridaScriptsRef = useRef(onListFridaScripts);
  listFridaScriptsRef.current = onListFridaScripts;
  const [activity, setActivity] = useState([]);
  const [activityQuery, setActivityQuery] = useState("");
  const [activityKind, setActivityKind] = useState("all");
  const [activityNotice, setActivityNotice] = useState("");
  const [activityBusy, setActivityBusy] = useState(false);
  const [terminalTab, setTerminalTab] = useState("console");
  const [appChoices, setAppChoices] = useState([]);
  const labelCache = useRef(new Map());

  useEffect(() => {
    if (defaultPackage) setFridaPackage((current) => current || defaultPackage);
  }, [defaultPackage]);

  async function refreshAppChoices() {
    if (typeof onAdb !== "function") return [];
    try {
      let result = await adbText("shell pm list packages -3");
      let packages = packageNames(result.text);
      if (!packages.length) {
        result = await adbText("shell pm list packages");
        packages = packageNames(result.text);
      }
      if (packages.length) setAppChoices(packages);
      return packages;
    } catch {
      return [];
    }
  }

  useEffect(() => {
    if (!ready || typeof onAdb !== "function") return undefined;
    let active = true;
    (async () => {
      const packages = await refreshAppChoices();
      if (!active) return;
      if (!packages.length) setAppChoices((current) => current);
    })();
    return () => { active = false; };
  }, [ready, defaultPackage]);

  // Installs and emulator resets change the third-party package list. Refresh
  // when the Frida tab opens instead of keeping the list from page load.
  useEffect(() => {
    if (terminalTab === "frida" && ready) void refreshAppChoices();
  }, [terminalTab, ready]);

  useEffect(() => {
    if (terminalTab !== "frida" || !ready) return undefined;
    if (typeof listFridaScriptsRef.current !== "function") return undefined;
    let active = true;
    (async () => {
      try {
        const remote = await listFridaScriptsRef.current();
        if (active) setFridaScripts(mergeFridaScripts(remote));
      } catch {
        // Keep the built-in list when the runner is not ready yet. A deleted
        // session returns 404/409; that is not a console-worthy failure.
      }
    })();
    return () => { active = false; };
  }, [terminalTab, ready]);

  useEffect(() => {
    if (!activityApi?.list) return undefined;
    let cancelled = false;
    activityApi.list()
      .then((items) => { if (!cancelled) setActivity(Array.isArray(items) ? items : []); })
      .catch(() => { /* A new device may not have activity yet. */ });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (!fridaLogPath || typeof onExec !== "function") return undefined;
    let active = true;
    const timer = setInterval(async () => {
      try {
        const result = await onExec(`sh -c "tail -c 20000 ${fridaLogPath}"`);
        if (active && result?.stdout != null) setFridaLog(result.stdout);
      } catch {
        // The log file may not exist for the first second.
      }
    }, 2000);
    return () => { active = false; clearInterval(timer); };
  }, [fridaLogPath]);

  useEffect(() => {
    if (!fridaLogPath || typeof onExec !== "function") return undefined;
    const timer = setTimeout(async () => {
      try {
        const result = await onExec(`sh -c "tail -c 20000 ${fridaLogPath}"`);
        const output = result?.stdout || "";
        if (!output) return;
        await recordActivity({
          kind: "frida",
          label: `Frida ${fridaScript} final log`,
          command: `tail ${fridaLogPath}`,
          stdout: output,
          log_path: fridaLogPath,
          status: "completed",
        });
      } catch {
        // The session may already have been stopped and saved.
      }
    }, (Math.max(30, Number(fridaDuration) || 300) + 8) * 1000);
    return () => clearTimeout(timer);
  }, [fridaLogPath]);

  function lastOutputLine(value) {
    const lines = String(value || "").trim().split(/\r?\n/).filter(Boolean);
    return lines[lines.length - 1] || "";
  }

  function quotePath(value) {
    return `'${String(value || "/").replace(/'/g, "'\\''")}'`;
  }

  function summarize(value) {
    try {
      const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
      return String(text || "").slice(0, 16000);
    } catch {
      return String(value || "").slice(0, 16000);
    }
  }

  function findModule(token) {
    const value = String(token || "").toLowerCase();
    if (!value) return null;
    return ANDROID_SCAN_MODULES.find((module) => (
      module.id === value || String(module.label || "").toLowerCase().includes(value)
    )) || null;
  }

  async function recordActivity(entry) {
    const item = {
      id: globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random().toString(16).slice(2)}`,
      ts: new Date().toISOString(),
      ...entry,
    };
    setActivity((current) => [...current, item].slice(-400));
    if (activityApi?.add) {
      try {
        const next = await activityApi.add(item);
        if (Array.isArray(next)) setActivity(next);
      } catch (activityError) {
        setActivityNotice(activityError.message || "Activity was kept locally; the server write failed.");
      }
    }
    return item;
  }

  async function clearActivity() {
    if (!activityApi?.clear) return;
    if (!window.confirm("Clear the activity log for this device?")) return;
    setActivityBusy(true);
    setActivityNotice("");
    try {
      await activityApi.clear();
      setActivity([]);
    } catch (activityError) {
      setActivityNotice(activityError.message || "Could not clear the activity log.");
    } finally {
      setActivityBusy(false);
    }
  }

  function downloadActivity() {
    const blob = new Blob([JSON.stringify(activity, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `helio-scan-activity-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  async function loadActivityLog(entry) {
    if (!entry?.log_path || typeof onExec !== "function") return;
    try {
      const result = await onExec(`sh -c "tail -c 20000 ${entry.log_path}"`);
      const output = result?.stdout || "";
      setFridaLog(output);
      await recordActivity({
        kind: "log",
        label: `Log: ${entry.label || entry.log_path}`,
        command: `tail ${entry.log_path}`,
        stdout: output,
        stderr: result?.stderr || "",
        exit_code: result?.exit_code ?? null,
        log_path: entry.log_path,
        status: "completed",
      });
    } catch (logError) {
      setActivityNotice(logError.message || "Could not read the log.");
    }
  }

  const shownActivity = activity.filter((item) => {
    if (activityKind !== "all" && item.kind !== activityKind) return false;
    if (!activityQuery.trim()) return true;
    const haystack = `${item.kind || ""} ${item.label || ""} ${item.command || ""} ${item.stdout || ""} ${item.stderr || ""}`.toLowerCase();
    return haystack.includes(activityQuery.trim().toLowerCase());
  }).slice(-200).reverse();

  async function run(event) {
    event.preventDefault();
    const raw = command.trim();
    if (!raw) return;
    if (raw.startsWith("/")) {
      setBusy("run");
      setError("");
      try {
        const result = await runSlash(raw);
        setHistory((current) => [{ ...result, command: raw }, ...current].slice(0, 20));
        setCommands((current) => [raw, ...current.filter((item) => item !== raw)].slice(0, 50));
        setHistoryIndex(-1);
        setDraft("");
        setCommand("");
      } catch (slashError) {
        setHistory((current) => [{
          command: raw,
          stdout: "",
          stderr: slashError.message || "Command failed.",
          exit_code: null,
          ok: false,
        }, ...current].slice(0, 20));
      } finally {
        setBusy("");
      }
      return;
    }
    const normalized = raw.replace(/^adb\s+(?:-s\s+\S+\s+)?/, "");
    const adbLike = /^adb\b/.test(raw)
      || /^(shell|exec-out|push|pull|install|uninstall|forward|reverse|root|unroot|logcat|devices|wait-for-device|get-state|get-serialno|reboot|backup|restore|bugreport|screencap|screenrecord|tcpip|usb)\b/.test(normalized);
    // Bare commands run on the device, not in the runner container. Use an
    // explicit local tool name (or sh -c) for runner-side commands.
    const localTool = /^(frida|frida-ps|objection|mitmproxy|mitmdump|apktool|jadx|keytool|apksigner|aapt|aapt2|python3|curl|wget|unzip|zip|sh|bash|env|which|java|node|npm|git)\b/.test(raw);
    const isCd = /^cd(\s|$)/.test(raw);
    setBusy("run");
    setError("");
    try {
      let result;
      if (adbLike) {
        if (normalized.startsWith("shell ")) {
          const shellCommand = normalized.slice(6).trim();
          // `adb shell devices`, `adb shell install`, etc. are host-side adb
          // commands. Route them to the host adb path instead of sending them
          // to the device shell.
          const hostAdb = new Set(["devices", "install", "install-multiple", "uninstall", "pull", "push", "wait-for-device", "get-state", "get-serialno", "root", "unroot", "reboot", "forward", "reverse", "logcat"]);
          const firstShellToken = shellCommand.split(/\s+/)[0];
          if (hostAdb.has(firstShellToken)) {
            result = await onAdb(shellCommand);
          } else {
            const prefixed = deviceCwd && deviceCwd !== "/" ? `shell cd ${deviceCwd} && ${shellCommand}` : `shell ${shellCommand}`;
            result = await onAdb(isCd ? `${prefixed} && pwd` : prefixed);
            if (isCd) {
              const next = lastOutputLine(result?.stdout);
              if (next) setDeviceCwd(next);
            }
          }
        } else {
          result = await onAdb(normalized);
        }
      } else if (localTool) {
        const prefixed = `cd ${quotePath(runnerCwd)} && ${raw}`;
        result = await onExec(isCd ? `${prefixed} && pwd` : prefixed);
        if (isCd) {
          const next = lastOutputLine(result?.stdout);
          if (next) setRunnerCwd(next);
        }
      } else {
        const prefixed = `shell cd ${deviceCwd} && ${raw}`;
        result = await onAdb(isCd ? `${prefixed} && pwd` : prefixed);
        if (isCd) {
          const next = lastOutputLine(result?.stdout);
          if (next) setDeviceCwd(next);
        }
      }
      setHistory((current) => [{ ...result, command: raw }, ...current].slice(0, 20));
      setCommands((current) => [raw, ...current.filter((item) => item !== raw)].slice(0, 50));
      setHistoryIndex(-1);
      setDraft("");
      setCommand("");
      void recordActivity({
        kind: adbLike ? "adb" : localTool ? "runner" : "device",
        label: raw.split(/\s+/)[0],
        command: raw,
        stdout: result?.stdout || "",
        stderr: result?.stderr || "",
        exit_code: result?.exit_code ?? null,
        duration_ms: result?.duration_ms ?? null,
        status: result?.ok || result?.exit_code === 0 ? "completed" : "failed",
      });
    } catch (runError) {
      const message = runError.message || "Command failed.";
      setHistory((current) => [{
        command: raw,
        stdout: "",
        stderr: message,
        exit_code: null,
        ok: false,
      }, ...current].slice(0, 20));
      void recordActivity({
        kind: "command",
        label: raw.split(/\s+/)[0],
        command: raw,
        stderr: message,
        status: "failed",
      });
    } finally {
      setBusy("");
    }
  }

  async function uploadCaFile(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file || !onUploadCa) return;
    setBusy("ca-upload");
    setError("");
    setCaNotice("");
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      let binary = "";
      for (let index = 0; index < bytes.length; index += 1) binary += String.fromCharCode(bytes[index]);
      const result = await onUploadCa({ filename: file.name, data: btoa(binary) });
      if (result?.installed) {
        setCaNotice(`Installed ${result.subject || file.name}`);
      } else {
        setCaNotice(result?.reason || `Certificate ${file.name} was uploaded but not installed.`);
      }
    } catch (uploadError) {
      setError(uploadError.message || "Could not install the certificate.");
    } finally {
      setBusy("");
    }
  }

  async function submitProxy(event) {
    event.preventDefault();
    if (!onSetProxy) return;
    setBusy("proxy-set");
    setError("");
    try {
      await onSetProxy(proxyAddress.trim());
    } catch (proxyError) {
      setError(proxyError.message || "Could not set the proxy.");
    } finally {
      setBusy("");
    }
  }

  async function refreshFridaScripts() {
    if (typeof listFridaScriptsRef.current !== "function") return fridaScripts;
    setFridaScriptsBusy(true);
    try {
      const remote = await listFridaScriptsRef.current();
      const merged = mergeFridaScripts(remote);
      setFridaScripts(merged);
      if (merged.length && !merged.some((item) => item.name === fridaChainPick)) {
        setFridaChainPick(merged[0].name);
      }
      return merged;
    } catch (listError) {
      setFridaNotice(listError.message || "Could not list Frida scripts.");
      return fridaScripts;
    } finally {
      setFridaScriptsBusy(false);
    }
  }

  async function uploadFridaPayload(event) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    if (typeof onUploadFridaScript !== "function") {
      setFridaNotice("Payload upload is not available in this view.");
      return;
    }
    if (file.size > 512 * 1024) {
      setFridaNotice("Payload must be 512 KB or smaller.");
      return;
    }
    setFridaUploadBusy(true);
    setFridaNotice("");
    setError("");
    try {
      const content = await file.text();
      const result = await onUploadFridaScript(file.name, content);
      const name = result?.name || file.name;
      setFridaNotice(`Uploaded ${name}${result?.replaced ? " (replaced the previous copy)" : ""}.`);
      const merged = await refreshFridaScripts();
      setFridaChainPick(name);
      if (merged.some((item) => item.name === name)) {
        setFridaChain((current) => (current.includes(name) ? current : [...current, name]));
      }
      void recordActivity({
        kind: "frida",
        label: `Uploaded Frida payload ${name}`,
        command: `upload ${file.name}`,
        stdout: result?.path || "",
        status: "completed",
        meta: { filename: name, size: result?.size || file.size, replaced: Boolean(result?.replaced) },
      });
    } catch (uploadError) {
      setFridaNotice(uploadError.message || "Could not upload the payload.");
    } finally {
      setFridaUploadBusy(false);
    }
  }

  function addFridaChainScript(name) {
    const value = String(name || fridaChainPick || "").trim();
    if (!value) return;
    setFridaChain((current) => (current.includes(value) ? current : [...current, value]));
  }

  function removeFridaChainScript(index) {
    setFridaChain((current) => current.filter((_, itemIndex) => itemIndex !== index));
  }

  function moveFridaChainScript(index, delta) {
    setFridaChain((current) => {
      const next = [...current];
      const target = index + delta;
      if (target < 0 || target >= next.length) return current;
      [next[index], next[target]] = [next[target], next[index]];
      return next;
    });
  }

  async function startFridaSession(scriptNames, pkg, seconds) {
    const duration = Math.max(30, Math.min(1800, Number(seconds) || 300));
    const names = (Array.isArray(scriptNames) ? scriptNames : [scriptNames])
      .map((name) => String(name || "").trim())
      .filter(Boolean);
    if (!names.length) throw new Error("Select at least one Frida script.");
    let available = fridaScripts;
    if (names.some((name) => !available.some((script) => script.name === name)) && typeof refreshFridaScripts === "function") {
      // Uploaded payloads may have been added since the panel last refreshed.
      // Resolve them lazily so /frida custom.js works after an upload without
      // requiring a separate /payloads command.
      available = await refreshFridaScripts();
    }
    const resolved = names.map((name) => {
      const item = available.find((script) => script.name === name);
      if (!item) throw new Error(`Unknown script ${name}. Upload it in the Frida scripts panel first, or run /payloads to list available scripts.`);
      return item;
    });
    const label = resolved.map((item) => item.name).join(" + ");
    const logStem = resolved.map((item) => item.name.replace(/\.js$/i, "")).join("-").slice(0, 48);
    let logPath = `/data/frida-logs/frida-${logStem}-${Date.now()}.log`;
    const loadArgs = resolved.map((item) => `-l ${item.path}`).join(" ");
    const command = `frida -U -f ${pkg} ${loadArgs} -q -t ${duration}`;
    if (fridaLogPath) {
      setFridaNotice("Stopped the previous Frida session before starting the new one.");
      await stopFridaScript(pkg).catch(() => null);
    } else {
      setFridaNotice("");
    }
    setFridaBusy(true);
    setError("");
    setFridaLog("");
    setFridaLogPath("");
    setFridaRunLabel(label);
    if (resolved.length === 1) setFridaScript(resolved[0].name);
    setFridaPackage(pkg);
    setFridaDuration(duration);
    try {
      if (!fridaReady && typeof onFrida === "function") {
        await onFrida("start");
        await new Promise((resolve) => setTimeout(resolve, 1500));
      }
      let result;
      if (typeof onFridaChain === "function") {
        result = await onFridaChain(pkg, resolved.map((item) => item.name), duration);
        if (result?.log) logPath = result.log;
      } else {
        result = await onExec(`sh -c "mkdir -p /data/frida-logs; nohup ${command} >${logPath} 2>&1 & echo started"`);
      }
      setFridaLogPath(logPath);
      void recordActivity({
        kind: "frida",
        label: `Frida ${label}`,
        command,
        stdout: result?.stdout || "",
        stderr: result?.stderr || "",
        exit_code: result?.exit_code ?? null,
        log_path: logPath,
        status: "running",
        meta: { scripts: resolved.map((item) => item.name), package: pkg, duration, mode: result?.mode || null },
      });
      return { ...result, logPath, command };
    } finally {
      setFridaBusy(false);
    }
  }

  async function runFridaScript(event = null) {
    event?.preventDefault();
    const pkg = fridaPackage.trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
      setError("Enter a package name, e.g. com.example.app.");
      return;
    }
    try {
      await startFridaSession(fridaScript, pkg, fridaDuration);
    } catch (runError) {
      setError(runError.message || "Could not start the Frida script.");
    }
  }

  async function runFridaChain() {
    const pkg = fridaPackage.trim();
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
      setError("Enter a package name, e.g. com.example.app.");
      return;
    }
    if (!fridaChain.length) {
      setError("Add at least one script to the chain.");
      return;
    }
    setFridaChainBusy(true);
    setError("");
    try {
      await startFridaSession(fridaChain, pkg, fridaDuration);
    } catch (chainError) {
      setError(chainError.message || "Could not start the Frida chain.");
    } finally {
      setFridaChainBusy(false);
    }
  }

  async function stopFridaScript(pkgArg) {
    const pkg = String(pkgArg || fridaPackage || "").trim();
    const wasRunning = Boolean(fridaLogPath);
    if (/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
      if (typeof onFridaStop === "function") {
        await onFridaStop(pkg).catch(() => {});
      } else if (typeof onExec === "function") {
        await onExec(`sh -c "pkill -f 'frida -U -f ${pkg}' || true"`).catch(() => {});
      }
    }
    if (wasRunning) {
      let output = "";
      try {
        const result = await onExec(`sh -c "tail -c 20000 ${fridaLogPath}"`);
        output = result?.stdout || "";
        setFridaLog(output);
      } catch { /* The log may already be gone. */ }
      void recordActivity({
        kind: "frida",
        label: `Frida ${fridaRunLabel} stopped`,
        command: `stop ${pkg}`,
        stdout: output,
        status: "stopped",
        log_path: fridaLogPath,
      });
    }
    setFridaLogPath("");
    return pkg;
  }

  function slashHelp() {
    return [
      "Terminal shortcuts. Anything else is a device or runner command.",
      "",
      "Frida (no suite/module run):",
      "  /scripts                       list built-in scripts",
      "  /payloads                      list built-in and uploaded scripts",
      "  /chain <pkg> <script> [script...] [--secs N]",
      "                                 run several scripts in order",
      "  /bypass [package] [secs]       run bypass.js (root/emulator/debugger)",
      "  /frida <script> [package] [s]  run any built-in script",
      "  /run <script> <package> [s]    same as /frida",
      "  /stop [package]                stop the script session and save its log",
      "  /log                           refresh the current script log",
      "",
      "Modules and attacks:",
      "  /modules                       list every Android check module",
      "  /module <id|name> [--state-changing]",
      "                                 run one check, no other modules",
      "  /module-status [id]            show module progress/results",
      "  /attack <action>               root, unroot, frida-on, frida-off,",
      "                                 unpin, unpin-stop, components, fuzz [kind]",
      "  /root | /unroot | /unpin       shortcuts for the common attacks",
      "  /proxy <host:port>             set the device HTTP proxy",
      "  /ca                            install the HelioScan proxy CA",
      "",
      "History and device:",
      "  /enumerate                     lay of the land: device, foreground, apps",
      "  /tools                         list aapt, apktool, jadx, frida, and runner tools",
      "  /enumerate <package|name>      details for one installed app",
      "  /apps [filter] [--system]      list third-party (or all) packages",
      "  /running                       running app processes",
      "  /foreground                    current foreground activity",
      "  /device                        build, ABI, SELinux, root posture",
      "  /network                       interfaces, routes, DNS, proxy, listeners",
      "  /components                    exported components for the selected app",
      "  /files [package]               list the app data directory",
      "  /labels [query]                search app labels (pulls APKs; slower)",
      "  /use <package>                 use this package for /bypass and /unpin",
      "  /history                       show recent activity entries",
      "  /activity                      reload the activity log",
      "  /ps                            list processes via frida-ps -U",
      "  /frida-on | /frida-off         start/stop frida-server",
      "",
      "",
      "Custom templates:",
      ...DEVICE_SLASH_TEMPLATES.map((item) => `  ${item.usage.padEnd(34)} ${item.description}`),
      "",
      "Examples:",
      "  /enumerate",
      "  /enumerate mybank",
      "  /apps bank",
      "  /bypass com.example.bank 600",
      "  /chain com.example.bank bypass.js ssl-unpinning.js --secs 600",
      "  /module bypass --state-changing",
      "  /attack unpin",
      "  /attack fuzz activity",
    ].join("\n");
  }

  async function detectForegroundPackage() {
    try {
      const result = await onAdb("shell dumpsys window displays | grep -E 'mCurrentFocus|mFocusedApp'");
      const match = String(result?.stdout || "").match(/\b([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\/[A-Za-z0-9_.$]+/);
      return match ? match[1] : "";
    } catch {
      return "";
    }
  }

  function linesOf(text) {
    return String(text || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  }

  async function adbText(command) {
    const result = await onAdb(command);
    return {
      text: String(result?.stdout || ""),
      stderr: String(result?.stderr || ""),
      code: result?.exit_code ?? null,
    };
  }

  function packageNames(text) {
    return [...new Set(linesOf(text).map((line) => line.replace(/^package:/, "").trim()).filter(Boolean))];
  }

  function foregroundFrom(text) {
    const line = linesOf(text).find((item) => /mCurrentFocus|mFocusedApp|mResumedActivity|topResumedActivity/.test(item)) || "";
    const match = line.match(/([A-Za-z][A-Za-z0-9_.]*\/[A-Za-z0-9_.$]+)/);
    return match ? match[1] : "";
  }

  function dumpValue(text, pattern) {
    const match = String(text || "").match(pattern);
    return match ? String(match[1] || "").trim() : "";
  }

  async function pullAppLabel(pkg) {
    if (labelCache.current.has(pkg)) return labelCache.current.get(pkg);
    try {
      const paths = linesOf((await adbText(`shell pm path ${pkg}`)).text).map((line) => line.replace(/^package:/, "").trim());
      if (!paths.length) return "";
      const apk = paths.find((item) => item.endsWith("/base.apk")) || paths[0];
      const safe = pkg.replace(/[^A-Za-z0-9._-]/g, "_");
      const local = `/tmp/enum-${safe}.apk`;
      const pulled = await onAdb(`pull ${apk} ${local}`);
      if ((pulled?.exit_code ?? 1) !== 0) return "";
      const badging = await onExec(`aapt dump badging ${local}`);
      const labelMatch = String(badging?.stdout || "").match(/^application-label:'([^']*)'/m);
      const label = labelMatch ? labelMatch[1].trim() : "";
      await onExec(`rm -f ${local}`).catch(() => {});
      if (label) labelCache.current.set(pkg, label);
      return label;
    } catch {
      return "";
    }
  }

  async function collectPackages() {
    const all = packageNames((await adbText("shell pm list packages")).text);
    const third = packageNames((await adbText("shell pm list packages -3")).text);
    return { all, third };
  }

  async function appProcessLines() {
    const formatted = await adbText("shell ps -A -o PID,USER,NAME");
    if (formatted.text.trim()) {
      const rows = linesOf(formatted.text).filter((line) => /^\d+\s+\S+\s+\S+\.\S+/.test(line));
      if (rows.length) return rows;
    }
    const fallback = await adbText("shell ps -A");
    return linesOf(fallback.text)
      .filter((line) => !/^\s*USER\s+PID\b/.test(line))
      .filter((line) => /[A-Za-z0-9_]\.[A-Za-z0-9_.]+$/.test(line));
  }

  async function resolvePackages(query) {
    const q = String(query || "").trim().toLowerCase();
    const { all, third } = await collectPackages();
    const source = third.length ? third : all;
    let matches = source.filter((pkg) => pkg.toLowerCase() === q);
    if (!matches.length) matches = source.filter((pkg) => pkg.toLowerCase().includes(q));
    if (!matches.length) matches = all.filter((pkg) => pkg.toLowerCase().includes(q));
    if (!matches.length) {
      for (const [pkg, label] of labelCache.current) {
        if (label.toLowerCase().includes(q) || pkg.toLowerCase().includes(q)) matches.push(pkg);
      }
    }
    return { matches: [...new Set(matches)], all, third };
  }

  async function enumerateApp(pkg) {
    const dump = await adbText(`shell dumpsys package ${pkg}`);
    const paths = linesOf((await adbText(`shell pm path ${pkg}`)).text).map((line) => line.replace(/^package:/, "").trim());
    const launcher = await adbText(`shell cmd package resolve-activity --brief ${pkg}`);
    const pids = (await adbText(`shell pidof ${pkg}`)).text.trim();
    const label = await pullAppLabel(pkg);
    const d = dump.text;
    const versionName = dumpValue(d, /versionName=(\S+)/);
    const versionCode = dumpValue(d, /versionCode=(\d+)/);
    const userId = dumpValue(d, /userId=(\d+)/);
    const codePath = dumpValue(d, /codePath=([^\s]+)/);
    const dataDir = dumpValue(d, /dataDir=([^\s]+)/);
    const flags = dumpValue(d, /pkgFlags=\[([^\]]*)\]/) || dumpValue(d, /flags=\[([^\]]*)\]/);
    const firstInstall = dumpValue(d, /firstInstallTime=(.+)/);
    const lastUpdate = dumpValue(d, /lastUpdateTime=(.+)/);
    const launcherLine = linesOf(launcher.text).filter((line) => line.includes("/")).pop() || "";
    const permsBlock = String(d).split("requested permissions:")[1]?.split(/\n\s*(?:install permissions:|User \d+:)/)[0] || "";
    const permissions = linesOf(permsBlock).filter((line) => /^[A-Za-z0-9_.]+$/.test(line));
    setFridaPackage(pkg);
    setAppChoices((current) => (current.includes(pkg) ? current : [pkg, ...current]).slice(0, 500));
    return [
      `app         ${pkg}`,
      label ? `label       ${label}` : null,
      versionName || versionCode ? `version     ${versionName || "?"}${versionCode ? ` (${versionCode})` : ""}` : null,
      userId ? `uid         ${userId}` : null,
      codePath ? `code        ${codePath}` : null,
      dataDir ? `data        ${dataDir}` : null,
      flags ? `flags       ${flags}` : null,
      firstInstall ? `installed   ${firstInstall}` : null,
      lastUpdate ? `updated     ${lastUpdate}` : null,
      launcherLine ? `launcher    ${launcherLine}` : null,
      pids ? `running     pid ${pids}` : "running     not running",
      paths.length ? `apks\n${paths.map((item) => `  ${item}`).join("\n")}` : null,
      permissions.length
        ? `permissions (${permissions.length})\n${permissions.slice(0, 30).map((item) => `  ${item}`).join("\n")}${permissions.length > 30 ? `\n  … ${permissions.length - 30} more` : ""}`
        : null,
      `next        /bypass ${pkg}\n            /attack unpin ${pkg}\n            /module api_calls`,
    ].filter(Boolean).join("\n");
  }

  async function enumerateOverview() {
    const props = await adbText("shell getprop");
    const all = await adbText("shell pm list packages");
    const third = await adbText("shell pm list packages -3");
    const focus = await adbText("shell dumpsys activity activities");
    const identity = await adbText("shell id");
    const prop = (name) => dumpValue(props.text, new RegExp(`\\[${name}\\]: \\[([^\\]]*)\\]`));
    const allPkgs = packageNames(all.text);
    const thirdPkgs = packageNames(third.text);
    const systemCount = Math.max(0, allPkgs.length - thirdPkgs.length);
    const appProcesses = (await appProcessLines()).slice(0, 80);
    let fg = foregroundFrom(focus.text);
    if (!fg) {
      const window = await adbText("shell dumpsys window displays");
      fg = foregroundFrom(window.text);
    }
    const rooted = /uid=0\(root\)/.test(identity.text);
    setAppChoices(thirdPkgs.length ? thirdPkgs : allPkgs);
    return [
      `device      ${prop("ro.product.model") || prop("ro.product.device") || "unknown"} · Android ${prop("ro.build.version.release") || "?"} (SDK ${prop("ro.build.version.sdk") || "?"}) · ${prop("ro.product.cpu.abi") || "?"}`,
      `root        ${rooted ? "yes" : "no"} · frida-server ${fridaReady ? "running" : "not started"}`,
      `foreground  ${fg || "unknown"}`,
      `packages    ${allPkgs.length} installed · ${thirdPkgs.length} third-party · ${systemCount} system`,
      "",
      "third-party apps",
      ...(thirdPkgs.length ? thirdPkgs.slice(0, 120).map((pkg) => `  ${pkg}${labelCache.current.get(pkg) ? `  — ${labelCache.current.get(pkg)}` : ""}`) : ["  (none)"]),
      thirdPkgs.length > 120 ? `  … ${thirdPkgs.length - 120} more (use /apps <filter>)` : null,
      "",
      "running app processes",
      ...(appProcesses.length ? appProcesses.map((line) => `  ${line}`) : ["  (none)"]),
      "",
      "next        /enumerate <package|name>  ·  /apps <filter>  ·  /running  ·  /foreground",
    ].filter((line) => line !== null).join("\n");
  }

  async function enumerateQuery(query) {
    const { matches } = await resolvePackages(query);
    if (!matches.length) {
      return `No package matched "${query}".\nRun /apps to list installed packages, or /labels ${query} to search app labels.`;
    }
    if (matches.length > 1) {
      const rows = matches.slice(0, 60).map((pkg) => `  ${pkg}${labelCache.current.get(pkg) ? `  — ${labelCache.current.get(pkg)}` : ""}`);
      return `${matches.length} matches for "${query}":\n${rows.join("\n")}${matches.length > 60 ? `\n  … ${matches.length - 60} more` : ""}\n\nUse /enumerate <exact.package>.`;
    }
    return enumerateApp(matches[0]);
  }

  async function labelSearch(query) {
    const { all, third } = await collectPackages();
    const packages = (third.length ? third : all);
    const candidates = [...packages]
      .sort((a, b) => Number(labelCache.current.has(a)) - Number(labelCache.current.has(b)))
      .slice(0, 12);
    const rows = [];
    for (const pkg of candidates) {
      const label = labelCache.current.get(pkg) || await pullAppLabel(pkg);
      if (label) rows.push({ pkg, label });
    }
    for (const [pkg, label] of labelCache.current) {
      if (!rows.some((row) => row.pkg === pkg)) rows.push({ pkg, label });
    }
    setAppChoices(rows.map((row) => row.pkg));
    const q = String(query || "").trim().toLowerCase();
    const matches = rows.filter(({ pkg, label }) => !q || label.toLowerCase().includes(q) || pkg.toLowerCase().includes(q));
    const output = matches.length
      ? matches.map(({ pkg, label }) => `${label}  —  ${pkg}`).join("\n")
      : `No label matched "${query}".`;
    return `${output}\n\nSearched ${candidates.length} third-party app${candidates.length === 1 ? "" : "s"}${third.length > candidates.length ? ` of ${third.length}` : ""}.`;
  }

  async function runAttack(action, args) {
    const render = (result) => result?.stdout || result?.stderr || summarize(result ?? {});
    const record = (label, result, status) => recordActivity({
      kind: "attack",
      label,
      command: `/attack ${[action, ...args].filter(Boolean).join(" ")}`,
      stdout: summarize(result ?? {}),
      stderr: result?.stderr || "",
      exit_code: result?.exit_code ?? null,
      log_path: result?.log || "",
      status: status || result?.status || (result?.ok === false ? "failed" : "completed"),
    });

    if (action === "root") {
      if (typeof onRoot !== "function") throw new Error("Root is not available in this view.");
      const result = await onRoot();
      await record("Root device", result);
      return render(result);
    }
    if (action === "unroot") {
      if (typeof onUnroot !== "function") throw new Error("Unroot is not available in this view.");
      const result = await onUnroot();
      await record("Unroot device", result);
      return render(result);
    }
    if (action === "frida-on" || action === "frida-off") {
      if (typeof onFrida !== "function") throw new Error("Frida control is not available in this view.");
      const result = await onFrida(action === "frida-on" ? "start" : "stop");
      await record(action === "frida-on" ? "Start frida-server" : "Stop frida-server", result);
      return render(result) || (action === "frida-on" ? "frida-server starting" : "frida-server stopped");
    }
    if (action === "unpin") {
      if (typeof onUnpin !== "function") throw new Error("Unpin is not available in this view.");
      const pkg = String(args[0] || fridaPackage || defaultPackage || "").trim() || await detectForegroundPackage();
      const result = await onUnpin(pkg || undefined);
      await record("SSL pinning bypass", result, "running");
      return `unpin started for ${result?.package || pkg || "the app"}${result?.log ? `\nlog ${result.log}` : ""}`;
    }
    if (action === "unpin-stop") {
      if (typeof onUnpinStop !== "function") throw new Error("Unpin control is not available in this view.");
      const result = await onUnpinStop();
      await record("Stop SSL pinning bypass", result);
      return "unpin stopped";
    }
    if (action === "components") {
      if (typeof onScanComponents !== "function") throw new Error("Component scanning is not available in this view.");
      const result = await onScanComponents();
      await record("Scan components", result);
      return summarize(result?.components || result || {});
    }
    if (action === "fuzz") {
      if (typeof onFuzzComponents !== "function") throw new Error("Component fuzzing is not available in this view.");
      const kind = String(args[0] || "activity").toLowerCase();
      const plural = kind === "activity" ? "activities" : kind === "service" ? "services" : kind === "receiver" ? "receivers" : "providers";
      const result = await onFuzzComponents(kind);
      await record(`Fuzz ${plural}`, result);
      return summarize(result?.results || result || {});
    }
    throw new Error(`Unknown attack ${action}. Try /help.`);
  }

  async function runTemplate(template, args) {
    const opts = {};
    const rest = [];
    for (let index = 0; index < args.length; index += 1) {
      const arg = args[index];
      if (["--package", "-p"].includes(arg) && args[index + 1]) {
        opts.package = args[index + 1];
        index += 1;
        continue;
      }
      if (["--apk", "-a"].includes(arg) && args[index + 1]) {
        opts.apk = args[index + 1];
        index += 1;
        continue;
      }
      rest.push(arg);
    }
    let pkg = String(opts.package || rest[0] || fridaPackage || defaultPackage || "").trim();
    if (!pkg && (template.required || []).includes("package")) pkg = await detectForegroundPackage();
    let apk = String(opts.apk || rest[1] || template.defaults?.apk || "").trim();
    let tempApk = "";
    const wantsApk = (template.steps || []).some((step) => String(step.command || "").includes("${apk}"));
    // If the template needs an APK and none was supplied, pull the installed
    // base APK from the device rather than assuming a local path.
    if (!apk && wantsApk && pkg && typeof onAdb === "function") {
      const paths = linesOf((await adbText(`shell pm path ${pkg}`)).text).map((line) => line.replace(/^package:/, "").trim());
      const deviceApk = paths.find((item) => item.endsWith("/base.apk")) || paths[0];
      if (deviceApk) {
        const safe = pkg.replace(/[^A-Za-z0-9._-]/g, "_");
        tempApk = `/tmp/logicproxy-${safe}.apk`;
        const pulled = await onAdb(`pull ${deviceApk} ${tempApk}`);
        if ((pulled?.exit_code ?? 1) === 0) apk = tempApk;
      }
    }
    const values = { package: pkg, apk, runnerCwd, deviceCwd };
    for (const key of template.required || []) {
      if (!values[key]) throw new Error(`Missing ${key}. Usage: ${template.usage}`);
    }
    const render = (text) => String(text || "").replace(/\$\{(\w+)\}/g, (match, key) => (
      values[key] != null && values[key] !== "" ? values[key] : match
    ));
    const blocks = [];
    try {
      for (const step of template.steps || []) {
        if (step.kind === "exec" && !values.apk && String(step.command || "").includes("${apk}")) {
          blocks.push(`$ ${render(step.command)}\n(skipped: no APK path; pass --apk <path>)`);
          continue;
        }
        const rendered = render(step.command);
        let result;
        if (step.kind === "exec") {
          if (typeof onExec !== "function") throw new Error("Runner commands are not available in this view.");
          result = await onExec(`cd ${quotePath(runnerCwd)} && ${rendered}`);
        } else {
          if (typeof onAdb !== "function") throw new Error("ADB is not available in this view.");
          const deviceCommand = rendered.replace(/^adb\s+/i, "").replace(/^shell\s+/i, "");
          result = await onAdb(deviceCommand.startsWith("shell ") ? deviceCommand : `shell ${deviceCommand}`);
        }
        blocks.push(`$ ${rendered}\n${result?.stdout || result?.stderr || "(no output)"}`.trim());
      }
      const output = blocks.join("\n\n");
      await recordActivity({
        kind: "recon",
        label: template.name,
        command: `/${template.name}`,
        stdout: output,
        status: "completed",
      });
      return { stdout: output, stderr: "", exit_code: 0, ok: true };
    } finally {
      if (tempApk && typeof onExec === "function") {
        await onExec(`rm -f ${quotePath(tempApk)}`).catch(() => {});
      }
    }
  }

  async function runSlash(raw) {
    const [nameRaw, ...args] = raw.slice(1).trim().split(/\s+/);
    const name = String(nameRaw || "").toLowerCase();
    const done = (stdout, extra = {}) => ({ stdout, stderr: "", exit_code: 0, ok: true, ...extra });
    if (!name || name === "help" || name === "?") return done(slashHelp());
    const template = DEVICE_SLASH_TEMPLATES.find((item) => item.name === name || (item.aliases || []).includes(name));
    if (template) return runTemplate(template, args);
    if (["tools", "toolbox"].includes(name)) {
      if (typeof onExec !== "function") throw new Error("Runner tools are not available in this view.");
      const result = await onExec("which adb aapt aapt2 apktool jadx apkanalyzer frida frida-ps objection mitmdump mitmproxy sqlite3 openssl unzip curl strings readelf 2>&1");
      const output = result?.stdout || result?.stderr || "No runner tools found.";
      await recordActivity({
        kind: "recon",
        label: "Runner tools",
        command: "/tools",
        stdout: output,
        status: result?.exit_code === 0 ? "completed" : "partial",
      });
      return done(output);
    }
    if (["enumerate", "enum", "recon"].includes(name)) {
      const query = args.join(" ").trim();
      const output = query ? await enumerateQuery(query) : await enumerateOverview();
      await recordActivity({
        kind: "recon",
        label: query ? `Enumerate ${query}` : "Enumerate device",
        command: raw,
        stdout: output,
        status: "completed",
      });
      return done(output);
    }
    if (["apps", "packages", "pkgs"].includes(name)) {
      const includeSystem = args.includes("--system");
      const filter = args.filter((arg) => !arg.startsWith("--")).join(" ").toLowerCase();
      const result = await adbText(includeSystem ? "shell pm list packages" : "shell pm list packages -3");
      const allPackages = packageNames(result.text);
      setAppChoices(allPackages);
      const packages = filter ? allPackages.filter((pkg) => pkg.toLowerCase().includes(filter)) : allPackages;
      return done(`${packages.length} package${packages.length === 1 ? "" : "s"}${includeSystem ? " (all)" : " (third-party)"}\n${packages.join("\n")}`);
    }
    if (["running", "ps-apps"].includes(name)) {
      const rows = await appProcessLines();
      return done(rows.length ? rows.join("\n") : "No app processes are running.");
    }
    if (["foreground", "fg"].includes(name)) {
      const focus = await adbText("shell dumpsys activity activities");
      let value = foregroundFrom(focus.text);
      if (!value) {
        const window = await adbText("shell dumpsys window displays");
        value = foregroundFrom(window.text);
      }
      return done(value || "No foreground activity.");
    }
    if (["device", "device-info", "deviceinfo"].includes(name)) {
      const props = await adbText("shell getprop");
      const identity = await adbText("shell id");
      const selinux = await adbText("shell getenforce");
      const get = (key) => dumpValue(props.text, new RegExp(`\\[${key}\\]: \\[([^\\]]*)\\]`));
      const output = [
        `model        ${get("ro.product.manufacturer")} ${get("ro.product.model")}`.trim(),
        `device       ${get("ro.product.device")} · ${get("ro.product.name")}`,
        `android      ${get("ro.build.version.release")} (SDK ${get("ro.build.version.sdk")})`,
        `build        ${get("ro.build.id")} · ${get("ro.build.type")} · ${get("ro.build.tags")}`,
        `abi          ${get("ro.product.cpu.abi")}`,
        `security     ${get("ro.build.version.security_patch")}`,
        `fingerprint  ${get("ro.build.fingerprint")}`,
        `selinux      ${selinux.text.trim() || "unknown"}`,
        `root         ${/uid=0\(root\)/.test(identity.text) ? "yes" : "no"}`,
        `debuggable   ${get("ro.debuggable")} · secure ${get("ro.secure")} · adb-secure ${get("ro.adb.secure")}`,
        `frida        ${fridaReady ? "running" : "not started"}`,
      ].join("\n");
      await recordActivity({ kind: "recon", label: "Device information", command: raw, stdout: output, status: "completed" });
      return done(output);
    }
    if (["network", "net", "netinfo"].includes(name)) {
      const addr = await adbText("shell ip -o addr");
      const route = await adbText("shell ip route");
      const dns = await adbText("shell getprop net.dns1");
      const proxy = await adbText("shell settings get global http_proxy");
      let listeners = await adbText("shell ss -lntu");
      if (!listeners.text.trim()) listeners = await adbText("shell netstat -lntu");
      const hosts = await adbText("shell cat /etc/hosts");
      const output = [
        "addresses",
        ...linesOf(addr.text).map((line) => `  ${line}`),
        "routes",
        ...linesOf(route.text).map((line) => `  ${line}`),
        `dns          ${dns.text.trim() || "unset"}`,
        `http proxy   ${proxy.text.trim() || "unset"}`,
        "listening",
        ...linesOf(listeners.text).slice(0, 40).map((line) => `  ${line}`),
        "hosts",
        ...linesOf(hosts.text).map((line) => `  ${line}`),
      ].join("\n");
      await recordActivity({ kind: "recon", label: "Network information", command: raw, stdout: output, status: "completed" });
      return done(output);
    }
    if (["components", "component"].includes(name)) {
      if (typeof onScanComponents !== "function") throw new Error("Component enumeration is not available in this view.");
      const result = await onScanComponents();
      const components = result?.components || result || {};
      const kinds = [["activities", "activity"], ["services", "service"], ["receivers", "receiver"], ["providers", "provider"]];
      const rows = [];
      for (const [key, label] of kinds) {
        for (const component of components[key] || []) {
          rows.push(`${label.padEnd(9)} ${component.exported ? "exported" : "internal "} ${component.name}`);
        }
      }
      const output = rows.length ? rows.slice(0, 200).join("\n") + (rows.length > 200 ? `\n… ${rows.length - 200} more` : "") : "No components found.";
      await recordActivity({ kind: "recon", label: "Component enumeration", command: raw, stdout: output, status: "completed" });
      return done(output);
    }
    if (["files", "appfiles"].includes(name)) {
      const pkg = String(args[0] || fridaPackage || defaultPackage || "").trim();
      if (!pkg) throw new Error("Usage: /files <package> (or /use <package> first).");
      const result = await adbText(`shell ls -la /data/data/${pkg}`);
      const output = result.text || result.stderr || "No output.";
      await recordActivity({ kind: "recon", label: `Files ${pkg}`, command: raw, stdout: output, status: "completed" });
      return done(output);
    }
    if (["use", "select"].includes(name)) {
      const pkg = String(args[0] || "").trim();
      if (!pkg) throw new Error("Usage: /use com.example.app");
      setFridaPackage(pkg);
      setAppChoices((current) => (current.includes(pkg) ? current : [pkg, ...current]));
      return done(`selected ${pkg}. /bypass, /frida, and /attack unpin will use it.`);
    }
    if (["labels", "label"].includes(name)) {
      return done(await labelSearch(args.join(" ").trim()));
    }
    if (["scripts", "list"].includes(name)) {
      return done(`${FRIDA_SCRIPTS.map(([file, label]) => `${file.padEnd(24)} ${label}`).join("\n")}\n\n${ANDROID_SCAN_MODULES.map((module) => `${module.id.padEnd(24)} ${module.label}`).join("\n")}`);
    }
    if (["payloads", "uploaded-scripts"].includes(name)) {
      const list = await refreshFridaScripts();
      const output = list.length
        ? list.map((item) => `${item.source === "uploaded" ? "custom " : "builtin"} ${item.name.padEnd(28)} ${item.label || ""}`).join("\n")
        : "No Frida scripts found.";
      return done(output);
    }
    if (name === "chain") {
      const rest = [...args];
      let seconds = fridaDuration;
      const secondsIndex = rest.findIndex((arg) => arg === "--secs" || arg === "-s");
      if (secondsIndex >= 0) {
        seconds = rest[secondsIndex + 1];
        rest.splice(secondsIndex, 2);
      }
      const pkg = String(rest.shift() || fridaPackage || defaultPackage || "").trim() || await detectForegroundPackage();
      const scripts = rest.filter(Boolean);
      if (!pkg || !scripts.length) {
        throw new Error("Usage: /chain <package> <script> [script...] [--secs N]. Upload custom scripts in the Frida panel first.");
      }
      if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
        throw new Error("Enter a package name, e.g. com.example.app.");
      }
      const result = await startFridaSession(scripts, pkg, seconds);
      return done(`started chain ${scripts.join(" + ")} on ${pkg}\nlog ${result.logPath}`, {
        stderr: result?.stderr || "",
        exit_code: result?.exit_code ?? 0,
      });
    }
    if (["bypass", "run", "frida"].includes(name)) {
      const isBypass = name === "bypass";
      const script = isBypass ? "bypass.js" : args[0];
      const pkgArg = isBypass ? args[0] : args[1];
      const seconds = isBypass ? args[1] : args[2];
      if (!script) return done(FRIDA_SCRIPTS.map(([file, label]) => `${file.padEnd(24)} ${label}`).join("\n"));
      const pkg = String(pkgArg || fridaPackage || defaultPackage || "").trim() || await detectForegroundPackage();
      if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(pkg)) {
        throw new Error("No package. Usage: /bypass com.example.app (or /packages to find it).");
      }
      const result = await startFridaSession(script, pkg, seconds || fridaDuration);
      return done(`started ${script} on ${pkg}\nlog ${result.logPath}`, {
        stderr: result?.stderr || "",
        exit_code: result?.exit_code ?? 0,
      });
    }
    if (["stop", "kill"].includes(name)) {
      const pkg = await stopFridaScript(args[0]);
      return done(pkg ? `stopped ${pkg} and saved the log` : "No package to stop.");
    }
    if (name === "log") {
      if (!fridaLogPath) throw new Error("No script log yet. Start one with /bypass <package>.");
      const result = await onExec(`sh -c "tail -c 20000 ${fridaLogPath}"`);
      if (result?.stdout != null) setFridaLog(result.stdout);
      return { ...result, stdout: result?.stdout || "" };
    }
    if (name === "ps" || name === "apps-ps") {
      return onExec("frida-ps -U");
    }
    if (["frida-on", "frida-start"].includes(name)) {
      return done(await runAttack("frida-on", []));
    }
    if (["frida-off", "frida-stop"].includes(name)) {
      return done(await runAttack("frida-off", []));
    }
    if (["root", "unroot", "unpin"].includes(name)) {
      return done(await runAttack(name, args));
    }
    if (name === "proxy") {
      if (typeof onSetProxy !== "function") throw new Error("Proxy control is not available in this view.");
      const address = String(args[0] || "").trim();
      if (!/^[A-Za-z0-9_.-]+:\d{1,5}$/.test(address)) throw new Error("Usage: /proxy 10.0.2.2:8888");
      const result = await onSetProxy(address);
      await recordActivity({
        kind: "attack",
        label: "Set proxy",
        command: `/proxy ${address}`,
        stdout: summarize(result ?? {}),
        status: "completed",
      });
      return done(`proxy ${address}`);
    }
    if (name === "ca") {
      if (typeof onCa !== "function") throw new Error("CA installation is not available in this view.");
      const result = await onCa();
      await recordActivity({
        kind: "attack",
        label: "Install proxy CA",
        command: "/ca",
        stdout: summarize(result ?? {}),
        status: result?.installed === false ? "failed" : "completed",
      });
      return done(summarize(result ?? {}));
    }
    if (name === "attack") {
      return done(await runAttack(String(args[0] || "").toLowerCase(), args.slice(1)));
    }
    if (["modules", "module"].includes(name)) {
      if (!args[0] || ["list", "ls"].includes(String(args[0]).toLowerCase())) {
        return done(ANDROID_SCAN_MODULES.map((module) => `${module.id.padEnd(24)} ${module.label}${module.requires ? `  (${module.requires})` : ""}`).join("\n"));
      }
      if (typeof onModule !== "function") throw new Error("Module execution is not available in this view.");
      const module = findModule(args[0]);
      if (!module) throw new Error(`Unknown module ${args[0]}. /modules lists them.`);
      const allowStateChanging = args.includes("--state-changing") || args.includes("state-changing");
      const result = await onModule(module.id, { allowStateChanging });
      await recordActivity({
        kind: "module",
        label: module.label,
        command: `/module ${module.id}${allowStateChanging ? " --state-changing" : ""}`,
        stdout: summarize(result || {}),
        status: result?.status || "running",
        meta: { module: module.id, allow_state_changing: allowStateChanging },
      });
      if (typeof onModuleStatus === "function") {
        void (async () => {
          for (let attempt = 0; attempt < 240; attempt += 1) {
            await new Promise((resolve) => setTimeout(resolve, 5000));
            let status;
            try { status = await onModuleStatus(); } catch { continue; }
            const list = status?.modules || status?.result?.modules || [];
            const entry = list.find((item) => item.id === module.id);
            if (!entry || ["queued", "running", "pending"].includes(entry.status)) continue;
            await recordActivity({
              kind: "module",
              label: `${module.label} result`,
              command: `/module ${module.id}`,
              stdout: summarize(entry),
              status: entry.status,
              meta: { module: module.id },
            });
            break;
          }
        })();
      }
      return done(`started ${module.id} (${module.label})\nstatus: /module-status ${module.id}`);
    }
    if (["module-status", "module-result"].includes(name)) {
      if (typeof onModuleStatus !== "function") throw new Error("Module status is not available in this view.");
      const status = await onModuleStatus();
      const list = status?.modules || status?.result?.modules || [];
      const filter = String(args[0] || "").toLowerCase();
      const rows = (filter ? list.filter((module) => module.id === filter) : list)
        .map((module) => `${String(module.id).padEnd(24)} ${module.status || "queued"}${module.reason ? `  ${module.reason}` : ""}`);
      const output = rows.join("\n") || "No module status available yet.";
      if (status?.status && !["running", "queued", "paused", "idle"].includes(status.status)) {
        await recordActivity({
          kind: "module",
          label: "Module status snapshot",
          command: `/module-status${filter ? ` ${filter}` : ""}`,
          stdout: output,
          status: status.status,
        });
      }
      return done(output);
    }
    if (["history", "activity"].includes(name)) {
      if (name === "activity" && activityApi?.list) {
        try {
          const items = await activityApi.list();
          setActivity(Array.isArray(items) ? items : []);
        } catch { /* keep the local view */ }
      }
      const lines = activity.slice(-40).map((item) => {
        const state = item.status || (item.exit_code === 0 ? "exit 0" : item.exit_code != null ? `exit ${item.exit_code}` : "");
        return `${item.ts || ""} [${item.kind || "log"}] ${item.command || item.label || ""}${state ? `  (${state})` : ""}`;
      });
      return done(lines.join("\n") || "No activity recorded yet.");
    }
    if (["clear-history", "activity-clear"].includes(name)) {
      if (!activityApi?.clear) throw new Error("Activity clearing is not available in this view.");
      if (!window.confirm("Clear the activity log for this device?")) return done("Cancelled.");
      await activityApi.clear();
      setActivity([]);
      return done("Activity cleared.");
    }
    throw new Error(`Unknown command /${name}. Try /help.`);
  }

  async function scanComponents() {
    setComponentsBusy(true);
    setComponentsNotice("");
    try {
      const result = await onScanComponents();
      setComponents(result?.components || result || null);
    } catch (scanError) {
      setComponentsNotice(scanError.message || "Could not read components.");
    } finally {
      setComponentsBusy(false);
    }
  }

  async function launchComponent(kind, component) {
    setComponentsBusy(true);
    setComponentsNotice("");
    try {
      const result = await onLaunchComponent({ kind, name: component.name, authorities: component.authorities });
      setHistory((current) => [{
        command: `launch ${kind} ${component.name}`,
        stdout: result?.stdout || "",
        stderr: result?.stderr || "",
        exit_code: result?.exit_code ?? null,
        ok: Boolean(result?.ok),
      }, ...current].slice(0, 20));
      setTerminalTab("console");
    } catch (launchError) {
      setComponentsNotice(launchError.message || "Could not launch the component.");
    } finally {
      setComponentsBusy(false);
    }
  }

  const componentKindKey = fuzzKind === "activity" ? "activities" : fuzzKind === "service" ? "services" : fuzzKind === "receiver" ? "receivers" : "providers";
  const fuzzKindPlural = fuzzKind === "activity" ? "activities" : fuzzKind === "service" ? "services" : fuzzKind === "receiver" ? "receivers" : "providers";
  const kindComponents = components?.[componentKindKey] || [];
  const filteredKindComponents = kindComponents.filter((component) => !componentFilter.trim() || component.name.toLowerCase().includes(componentFilter.trim().toLowerCase()));
  const selectedComponentEntry = kindComponents.find((component) => component.name === selectedComponent) || filteredKindComponents[0] || null;

  async function fuzzComponents() {
    if (!window.confirm(`Launch every exported ${fuzzKind} in the installed app?`)) return;
    setComponentsBusy(true);
    setComponentsNotice("");
    try {
      const result = await onFuzzComponents(fuzzKind);
      const lines = (result?.results || []).map((item) => (
        `${item.ok ? "OK" : "FAIL"}  ${item.name}${item.exported ? "  (exported)" : ""}${item.permission ? `  [${item.permission}]` : ""}${item.stderr ? `  — ${String(item.stderr).slice(0, 140)}` : ""}`
      )).join("\n");
      setHistory((current) => [{
        command: `fuzz exported ${fuzzKindPlural}`,
        stdout: lines || "No components were found.",
        stderr: "",
        exit_code: 0,
        ok: true,
      }, ...current].slice(0, 20));
      setTerminalTab("console");
    } catch (fuzzError) {
      setComponentsNotice(fuzzError.message || "Could not fuzz components.");
    } finally {
      setComponentsBusy(false);
    }
  }

  async function pull(event) {
    event.preventDefault();
    const target = pullPath.trim();
    if (!target || !onPull) return;
    setPullBusy(true);
    setPullError("");
    setPullResult(null);
    try {
      setPullResult(await onPull(target));
    } catch (pullFailure) {
      setPullError(pullFailure.message || "Could not pull the file.");
    } finally {
      setPullBusy(false);
    }
  }

  const slashPrefix = command.startsWith("/") ? command.slice(1) : null;
  const slashTerm = slashPrefix !== null && !slashPrefix.includes(" ") ? slashPrefix.toLowerCase() : null;
  const slashSuggestions = slashTerm === null
    ? []
    : [...DEVICE_SLASH_COMMANDS, ...DEVICE_SLASH_TEMPLATES]
      .filter((item) => item.name.startsWith(slashTerm) || (item.aliases || []).some((alias) => alias.startsWith(slashTerm)))
      .slice(0, 10);
  const showSlashSuggestions = slashSuggestions.length > 0 && !slashDismissed;

  function insertSlashSuggestion(item) {
    if (!item) return;
    setCommand(`/${item.name} `);
    setSlashDismissed(true);
    setSlashIndex(0);
    window.setTimeout(() => commandInputRef.current?.focus(), 0);
  }

  function onCommandKeyDown(event) {
    if (showSlashSuggestions) {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        setSlashIndex((current) => (current + 1) % slashSuggestions.length);
        return;
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        setSlashIndex((current) => (current - 1 + slashSuggestions.length) % slashSuggestions.length);
        return;
      }
      if (event.key === "Tab") {
        event.preventDefault();
        insertSlashSuggestion(slashSuggestions[slashIndex] || slashSuggestions[0]);
        return;
      }
      if (event.key === "Enter") {
        const selected = slashSuggestions[slashIndex] || slashSuggestions[0];
        const exact = command.trim().toLowerCase() === `/${selected?.name || ""}`;
        if (!exact) {
          event.preventDefault();
          insertSlashSuggestion(selected);
          return;
        }
      }
      if (event.key === "Escape") {
        event.preventDefault();
        setSlashDismissed(true);
        return;
      }
    }
    if (event.key === "ArrowUp") {
      if (!commands.length) return;
      event.preventDefault();
      const next = Math.min(commands.length - 1, historyIndex + 1);
      if (historyIndex === -1) setDraft(command);
      setHistoryIndex(next);
      setCommand(commands[next]);
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      if (historyIndex <= 0) {
        setHistoryIndex(-1);
        setCommand(draft);
        return;
      }
      const next = historyIndex - 1;
      setHistoryIndex(next);
      setCommand(commands[next]);
    }
  }

  async function action(name, fn) {
    setBusy(name);
    setError("");
    try {
      await fn();
    } catch (actionError) {
      setError(actionError.message || `${name} failed.`);
    } finally {
      setBusy("");
    }
  }

  async function cleanApps() {
    if (!onCleanApps) return;
    if (!window.confirm("Uninstall all third-party apps except the app under test?")) return;
    setBusy("clean");
    setError("");
    try {
      const result = await onCleanApps();
      const removed = Array.isArray(result?.removed) ? result.removed : [];
      const failed = Array.isArray(result?.failed) ? result.failed : [];
      setHistory((current) => [{
        command: "clean third-party apps",
        stdout: `removed ${removed.length} app${removed.length === 1 ? "" : "s"}${result?.kept ? `; kept ${result.kept}` : ""}${failed.length ? `\nfailed:\n${failed.map((item) => `${item.package}: ${item.error}`).join("\n")}` : ""}`,
        stderr: "",
        exit_code: failed.length ? 1 : 0,
        ok: failed.length === 0,
      }, ...current].slice(0, 20));
      setTerminalTab("console");
    } catch (cleanError) {
      setError(cleanError.message || "Could not clean third-party apps.");
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="device-terminal">
      <div className="device-terminal-head">
        <span className="eyebrow">ADB / tools</span>
        <div className="device-terminal-actions">
          {(installAction || installFileAction) && (
            <>
              <button
                type="button"
                className="ghost compact"
                disabled={!ready || Boolean(busy)}
                onClick={() => {
                  if (installFileAction) installFileRef.current?.click();
                  else action("install", async () => { await installAction(); await refreshAppChoices(); });
                }}
                title={installFileAction ? "Install any APK, APKS, XAPK, or APKM on this emulator" : "Install the app under test"}
              >
                {busy === "install" ? "Installing…" : "Install APK"}
              </button>
              {installFileAction && (
                <input
                  ref={installFileRef}
                  type="file"
                  accept=".apk,.apks,.xapk,.apkm"
                  hidden
                  onChange={(event) => {
                    const file = event.target.files?.[0];
                    event.target.value = "";
                    if (file) action("install", async () => { await installFileAction(file); await refreshAppChoices(); });
                  }}
                />
              )}
            </>
          )}
          {onCleanApps && (
            <button type="button" className="ghost compact" disabled={!ready || Boolean(busy)} onClick={cleanApps} title="Uninstall third-party apps except the app under test">
              {busy === "clean" ? "Cleaning…" : "Clean apps"}
            </button>
          )}
          <button type="button" className="ghost compact" disabled={!ready || Boolean(busy) || rooted} onClick={() => action("root", onRoot)}>
            {busy === "root" ? "Rooting…" : "Root"}
          </button>
          <button type="button" className="ghost compact" disabled={!ready || Boolean(busy) || !rooted} onClick={() => action("unroot", onUnroot)}>
            {busy === "unroot" ? "Unrooting…" : "Unroot"}
          </button>
          <button type="button" className={`ghost compact${proxy ? " is-on" : ""}`} disabled={!ready || Boolean(busy)} onClick={() => action("proxy", () => onProxy(proxy ? "stop" : "start"))}>
            {busy === "proxy" ? "Working…" : proxy ? "Proxy off" : "Proxy on"}
          </button>
          <button type="button" className="ghost compact" disabled={!ready || Boolean(busy)} onClick={() => action("ca", onCa)}>
            {busy === "ca" ? "Installing…" : "CA"}
          </button>
          {onUploadCa && (
            <>
              <button
                type="button"
                className="ghost compact"
                disabled={!ready || Boolean(busy)}
                onClick={() => caInputRef.current?.click()}
                title="Upload a Burp Suite or other CA certificate (PEM or DER) and trust it on the device"
              >
                {busy === "ca-upload" ? "Installing…" : "Burp CA"}
              </button>
              <input
                ref={caInputRef}
                type="file"
                accept=".pem,.crt,.cer,.der"
                hidden
                onChange={uploadCaFile}
              />
            </>
          )}
          <button type="button" className={`ghost compact${fridaReady ? " is-on" : ""}`} disabled={!ready || Boolean(busy)} onClick={() => action("frida", () => onFrida(fridaReady ? "stop" : "start"))}>
            {busy === "frida" ? "Working…" : fridaReady ? "Frida off" : "Frida on"}
          </button>
          {onUnpin && (
            <button type="button" className="ghost compact" disabled={!ready || Boolean(busy)} onClick={() => action("unpin", onUnpin)}>
              {busy === "unpin" ? "Unpinning…" : "SSL unpin"}
            </button>
          )}
          {unpin?.ok && onUnpinStop && (
            <button type="button" className="ghost compact is-on" onClick={() => action("unpin-stop", onUnpinStop)}>Stop unpin</button>
          )}
          {unpin?.ok && onUnpinLog && (
            <button
              type="button"
              className="ghost compact"
              onClick={async () => {
                try {
                  const result = await onUnpinLog(unpin.log);
                  setHistory((current) => [{ command: "unpin log", stdout: result?.tail || "", stderr: "", exit_code: 0 }, ...current].slice(0, 20));
                } catch (logError) {
                  setError(logError.message || "Could not read the unpin log.");
                }
              }}
            >
              Unpin log
            </button>
          )}
          {onMitmLog && (
            <button
              type="button"
              className="ghost compact"
              onClick={async () => {
                try {
                  const result = await onMitmLog({ includeNoise: mitmNoise });
                  setHistory((current) => [{ command: "mitm log", stdout: (result.lines || []).join("\n"), stderr: "", exit_code: 0 }, ...current].slice(0, 20));
                } catch (logError) {
                  setError(logError.message || "Could not read the MITM log.");
                }
              }}
            >
              MITM log
            </button>
          )}
          {onMitmLog && (
            <button type="button" className={`ghost compact${mitmNoise ? " is-on" : ""}`} onClick={() => setMitmNoise((value) => !value)} title="Toggle advertising and analytics hosts in the MITM log">
              {mitmNoise ? "Hide noise" : "Show noise"}
            </button>
          )}
          {onMitmLog && (
            <button type="button" className={`ghost compact${mitmLive ? " is-on" : ""}`} onClick={() => setMitmLive((value) => !value)}>
              {mitmLive ? "Stop live" : "Live"}
            </button>
          )}
          {history.length > 0 && (
            <button type="button" className="ghost compact" onClick={() => setHistory([])}>Clear</button>
          )}
        </div>
      </div>
      <div className="device-terminal-tabs">
        <button type="button" className={terminalTab === "console" ? "active" : ""} onClick={() => setTerminalTab("console")}>Console</button>
        <button type="button" className={terminalTab === "activity" ? "active" : ""} onClick={() => setTerminalTab("activity")}>
          Activity{activity.length ? ` (${activity.length})` : ""}
        </button>
        <button type="button" className={terminalTab === "components" ? "active" : ""} onClick={() => setTerminalTab("components")}>
          Components{components ? ` (${Object.values(components).reduce((sum, list) => sum + (Array.isArray(list) ? list.length : 0), 0)})` : ""}
        </button>
        {onExec && (
          <button type="button" className={terminalTab === "frida" ? "active" : ""} onClick={() => setTerminalTab("frida")}>
            Frida{fridaLogPath ? " · live" : ""}
          </button>
        )}
      </div>
      <div className={`device-terminal-console${terminalTab === "console" ? "" : " hidden"}`}>
      {error && <div className="device-terminal-error">{error}</div>}
      {caNotice && <div className="device-terminal-notice">{caNotice}</div>}
      <div className="device-terminal-output">
        {history.length ? history.map((item, index) => (
          <div className="device-terminal-entry" key={`${item.command}-${index}`}>
            <div className="device-terminal-command">$ {item.command}</div>
            {item.stdout ? <VaultMarkedPre text={item.stdout} /> : null}
            {item.stderr ? <VaultMarkedPre className="error" text={item.stderr} /> : null}
            <div className="device-terminal-meta">exit {item.exit_code ?? "—"}{item.duration_ms != null ? ` · ${item.duration_ms} ms` : ""}</div>
          </div>
        )) : <div className="device-terminal-empty">adb shell …</div>}
      </div>
      <div className="device-terminal-cwd">cwd {deviceCwd}{runnerCwd !== "/app" ? ` · runner ${runnerCwd}` : ""}</div>
      <form className="device-terminal-form" onSubmit={run}>
        <div className="device-terminal-input-wrap">
          <input
            ref={commandInputRef}
            value={command}
            onChange={(event) => {
              setCommand(event.target.value);
              setSlashDismissed(false);
              setSlashIndex(0);
            }}
            placeholder="adb shell … or /help"
            disabled={!ready}
            spellCheck={false}
            autoComplete="off"
            aria-autocomplete="list"
            aria-expanded={showSlashSuggestions}
            onKeyDown={onCommandKeyDown}
          />
          {showSlashSuggestions && (
            <div className="terminal-suggestions" role="listbox" aria-label="Slash commands">
              {slashSuggestions.map((item, index) => (
                <button
                  type="button"
                  key={item.name}
                  role="option"
                  aria-selected={index === slashIndex}
                  className={`terminal-suggestion${index === slashIndex ? " active" : ""}`}
                  onMouseEnter={() => setSlashIndex(index)}
                  onMouseDown={(event) => event.preventDefault()}
                  onClick={() => insertSlashSuggestion(item)}
                >
                  <span className="terminal-suggestion-name">/{item.name}</span>
                  <span className="terminal-suggestion-usage">{item.usage}</span>
                  <span className="terminal-suggestion-desc">{item.description}</span>
                </button>
              ))}
            </div>
          )}
        </div>
        <button type="submit" className="secondary compact" disabled={!ready || Boolean(busy)}>
          {busy === "run" ? "Running…" : "Run"}
        </button>
      </form>
      </div>
      {onExec && (
        <div className={`device-frida${terminalTab === "frida" ? "" : " hidden"}`}>
          <div className="device-frida-head">
            <span className="device-text-label">Frida</span>
            {fridaLogPath ? (
              <span className="device-frida-status">
                <span className="device-frida-status-dot" aria-hidden="true" />
                <strong>{fridaRunLabel}</strong>
                <span>auto-stop {fridaDuration}s</span>
              </span>
            ) : null}
            <div className="device-frida-head-actions">
              <button type="button" className="ghost compact" disabled={!ready || !fridaLogPath} onClick={() => stopFridaScript()}>
                Stop session
              </button>
              <button type="button" className="ghost compact" disabled={!ready || fridaScriptsBusy} onClick={() => refreshFridaScripts()}>
                {fridaScriptsBusy ? "Reloading…" : "Reload scripts"}
              </button>
            </div>
          </div>

          <div className="device-frida-form">
            <label className="device-frida-field">
              <span>Script</span>
              <select
                value={fridaScript}
                onChange={(event) => setFridaScript(event.target.value)}
                disabled={!ready || fridaBusy || fridaChainBusy}
              >
                {fridaScripts.map((item) => (
                  <option value={item.name} key={`${item.source}:${item.name}`}>
                    {item.name} — {item.label}{item.source === "uploaded" ? " (uploaded)" : ""}
                  </option>
                ))}
              </select>
            </label>
            <label className="device-frida-field">
              <span>Package</span>
              <select
                value={fridaPackage}
                onChange={(event) => setFridaPackage(event.target.value)}
                disabled={!ready || fridaBusy || fridaChainBusy}
              >
                {!fridaPackage && <option value="">Select an installed app…</option>}
                {fridaPackage && !appChoices.includes(fridaPackage) && (
                  <option value={fridaPackage}>{fridaPackage}</option>
                )}
                {appChoices.map((pkg) => (
                  <option value={pkg} key={pkg}>{pkg}</option>
                ))}
              </select>
            </label>
            <label className="device-frida-timeout" title="Seconds to keep the Frida session attached. This is a timeout, not a start delay.">
              <span>Timeout</span>
              <input
                type="number"
                className="device-frida-duration"
                value={fridaDuration}
                min={30}
                max={1800}
                step={30}
                onChange={(event) => setFridaDuration(event.target.value)}
                disabled={!ready || fridaBusy || fridaChainBusy}
              />
              <span>s</span>
            </label>
          </div>

          <div className="device-frida-mode" role="group" aria-label="Frida mode">
            <button type="button" className={fridaMode === "single" ? "active" : ""} onClick={() => setFridaMode("single")}>
              Single script
            </button>
            <button type="button" className={fridaMode === "chain" ? "active" : ""} onClick={() => setFridaMode("chain")}>
              Chain{fridaChain.length ? ` (${fridaChain.length})` : ""}
            </button>
          </div>

          {fridaMode === "single" ? (
            <div className="device-frida-actions">
              <button type="button" className="primary compact" disabled={!ready || fridaBusy} onClick={() => runFridaScript()}>
                {fridaBusy ? "Starting…" : "Run script"}
              </button>
            </div>
          ) : (
            <div className="device-frida-chain">
              <div className="device-frida-chain-add">
                <span className="note">Add the selected script to the chain in order.</span>
                <button type="button" className="secondary compact" disabled={!ready || fridaChainBusy || !fridaScript} onClick={() => addFridaChainScript(fridaScript)}>
                  Add to chain
                </button>
              </div>
              {fridaChain.length ? (
                <ol className="device-frida-chain-list">
                  {fridaChain.map((name, index) => {
                    const item = fridaScripts.find((script) => script.name === name);
                    return (
                      <li key={`${name}:${index}`}>
                        <span className="device-frida-chain-order">{index + 1}</span>
                        <span className="device-frida-chain-name">{name}</span>
                        <span className="device-frida-chain-source">{item?.source === "uploaded" ? "uploaded" : "builtin"}</span>
                        <span className="device-frida-chain-actions">
                          <button type="button" className="ghost compact" title="Move earlier" disabled={index === 0 || fridaChainBusy} onClick={() => moveFridaChainScript(index, -1)}>↑</button>
                          <button type="button" className="ghost compact" title="Move later" disabled={index === fridaChain.length - 1 || fridaChainBusy} onClick={() => moveFridaChainScript(index, 1)}>↓</button>
                          <button type="button" className="ghost compact" title="Remove" disabled={fridaChainBusy} onClick={() => removeFridaChainScript(index)}>×</button>
                        </span>
                      </li>
                    );
                  })}
                </ol>
              ) : <div className="device-frida-chain-empty">Add scripts to build a chain.</div>}
              <div className="device-frida-actions">
                <button type="button" className="primary compact" disabled={!ready || fridaChainBusy || !fridaChain.length} onClick={runFridaChain}>
                  {fridaChainBusy ? "Starting…" : "Start chain"}
                </button>
              </div>
            </div>
          )}

          {fridaNotice ? <div className="device-terminal-notice">{fridaNotice}</div> : null}

          <details className="device-frida-upload">
            <summary>Upload custom payload</summary>
            <label>
              <input
                type="file"
                accept=".js,text/javascript"
                disabled={!ready || fridaUploadBusy || typeof onUploadFridaScript !== "function"}
                onChange={uploadFridaPayload}
              />
            </label>
            <small>{fridaUploadBusy ? "Uploading…" : "Text JavaScript, 512 KB max."}</small>
          </details>

          {fridaLogPath || fridaLog ? (
            <details className="device-frida-log-wrap" open={Boolean(fridaLogPath)}>
              <summary>Session log{fridaLogPath ? " · live" : ""}</summary>
              {fridaLogPath && (
                <div className="device-frida-logpath">
                  <span>{fridaLogPath}</span>
                  <button
                    type="button"
                    className="ghost compact"
                    onClick={() => recordActivity({
                      kind: "frida",
                      label: `Frida ${fridaRunLabel} log snapshot`,
                      command: `tail ${fridaLogPath}`,
                      stdout: fridaLog,
                      log_path: fridaLogPath,
                      status: "snapshot",
                    })}
                  >
                    Save log
                  </button>
                </div>
              )}
              <VaultMarkedPre className="device-frida-log" text={fridaLog || "Waiting for Frida output…"} />
            </details>
          ) : (
            <p className="note">Run a script or chain to see its session log.</p>
          )}
        </div>
      )}
      {activityApi && (
        <div className={`device-activity${terminalTab === "activity" ? "" : " hidden"}`}>
          <div className="device-activity-head">
            <span className="device-text-label">Activity log</span>
            <span className="note">{activity.length ? `${activity.length} entries` : "empty"}</span>
          </div>
          <div className="device-activity-actions">
            <input
              type="text"
              value={activityQuery}
              onChange={(event) => setActivityQuery(event.target.value)}
              placeholder="Filter commands and output"
              spellCheck={false}
              autoComplete="off"
            />
            <select value={activityKind} onChange={(event) => setActivityKind(event.target.value)}>
              <option value="all">All</option>
              <option value="command">Commands</option>
              <option value="adb">ADB</option>
              <option value="device">Device</option>
              <option value="runner">Runner</option>
              <option value="frida">Frida</option>
              <option value="module">Modules</option>
              <option value="attack">Attacks</option>
              <option value="recon">Recon</option>
              <option value="log">Logs</option>
            </select>
            <button
              type="button"
              className="secondary compact"
              onClick={async () => {
                try {
                  const items = await activityApi.list();
                  setActivity(Array.isArray(items) ? items : []);
                  setActivityNotice("");
                } catch (activityError) {
                  setActivityNotice(activityError.message || "Could not load activity.");
                }
              }}
            >
              Refresh
            </button>
            <button type="button" className="ghost compact" disabled={!activity.length} onClick={downloadActivity}>Download</button>
            <button type="button" className="ghost compact" disabled={!activity.length || activityBusy} onClick={clearActivity}>
              {activityBusy ? "Clearing…" : "Clear"}
            </button>
          </div>
          {activityNotice && <div className="device-terminal-error">{activityNotice}</div>}
          <div className="device-activity-list">
            {shownActivity.length ? shownActivity.map((item) => (
              <details className="device-activity-entry" key={item.id}>
                <summary>
                  <span className="device-activity-kind">{item.kind || "log"}</span>
                  <span className="device-activity-title">{item.command || item.label || "(no command)"}</span>
                  <span className={`device-activity-state${item.status === "failed" ? " failed" : item.status === "running" ? " running" : ""}`}>
                    {item.status || (item.exit_code === 0 ? "exit 0" : item.exit_code != null ? `exit ${item.exit_code}` : "")}
                  </span>
                </summary>
                <div className="device-activity-body">
                  <div className="device-activity-meta">
                    {item.ts}{item.duration_ms != null ? ` · ${item.duration_ms} ms` : ""}{item.label ? ` · ${item.label}` : ""}
                  </div>
                  {item.command ? <VaultMarkedPre text={`$ ${item.command}`} /> : null}
                  {item.stdout ? <VaultMarkedPre text={item.stdout} /> : null}
                  {item.stderr ? <VaultMarkedPre className="error" text={item.stderr} /> : null}
                  {item.log_path ? (
                    <button type="button" className="ghost compact" onClick={() => loadActivityLog(item)}>
                      Load log {item.log_path}
                    </button>
                  ) : null}
                </div>
              </details>
            )) : <div className="device-terminal-empty">No activity yet.</div>}
          </div>
        </div>
      )}
      <div className={`device-terminal-console${terminalTab === "console" ? "" : " hidden"}`}>
      {onSetProxy && (
        <div className="device-text-block">
          <span className="device-text-label">Proxy: {proxy || "off"}</span>
          {mitm ? <span className="note">mitm {mitm.address} · {mitm.capture_count || 0} flows</span> : null}
          <form className="device-text" onSubmit={submitProxy}>
            <input
              type="text"
              value={proxyAddress}
              onChange={(event) => setProxyAddress(event.target.value)}
              placeholder="10.0.2.2:8888"
              disabled={!ready}
              spellCheck={false}
              autoComplete="off"
            />
            <button type="submit" className="secondary compact" disabled={!ready || busy === "proxy-set"}>
              {busy === "proxy-set" ? "Setting…" : "Set"}
            </button>
          </form>
        </div>
      )}
      {onPull && (
        <div className="device-pull">
          <span className="device-text-label">Pull from device</span>
          <form className="device-text" onSubmit={pull}>
            <input
              type="text"
              value={pullPath}
              onChange={(event) => setPullPath(event.target.value)}
              placeholder="/sdcard/Download/file"
              disabled={!ready || pullBusy}
              spellCheck={false}
              autoComplete="off"
            />
            <button type="submit" className="secondary compact" disabled={!ready || pullBusy}>
              {pullBusy ? "Pulling…" : "Pull"}
            </button>
          </form>
          {pullError && <div className="device-terminal-error">{pullError}</div>}
          {pullResult?.preview?.text && (
            <VaultMarkedPre className="device-pull-preview" text={pullResult.preview.text} />
          )}
          {pullResult && fileUrl && pullResult.local_path && (
            <a className="device-pull-download" href={fileUrl(pullResult.local_path)} download={pullResult.filename}>
              Download {pullResult.filename}
            </a>
          )}
        </div>
      )}
      </div>
      <div className={`device-terminal-components${terminalTab === "components" ? "" : " hidden"}`}>
        {onScanComponents ? (
          <div className="device-components-panel">
            <div className="device-components-toolbar">
              <button type="button" className="primary compact" disabled={!ready || componentsBusy} onClick={scanComponents}>
                {componentsBusy ? "Scanning…" : components ? "Rescan components" : "Scan components"}
              </button>
              <select className="device-fuzz-kind" value={fuzzKind} onChange={(event) => setFuzzKind(event.target.value)}>
                <option value="activity">Activities</option>
                <option value="service">Services</option>
                <option value="receiver">Receivers</option>
                <option value="provider">Providers</option>
              </select>
              <select
                className="device-component-select"
                value={selectedComponentEntry?.name || ""}
                onChange={(event) => setSelectedComponent(event.target.value)}
                disabled={!kindComponents.length || componentsBusy}
              >
                <option value="">{kindComponents.length ? "Select a component…" : "No cached components"}</option>
                {kindComponents.map((component) => (
                  <option value={component.name} key={component.name}>
                    {component.name}{component.exported ? " (exported)" : ""}
                  </option>
                ))}
              </select>
              <button type="button" className="secondary compact" disabled={!selectedComponentEntry || componentsBusy} onClick={() => launchComponent(fuzzKind, selectedComponentEntry)}>
                Launch selected
              </button>
              <button type="button" className="secondary compact" disabled={!components || componentsBusy} onClick={fuzzComponents}>
                Fuzz {fuzzKindPlural}
              </button>
              <input
                className="device-component-filter"
                value={componentFilter}
                onChange={(event) => setComponentFilter(event.target.value)}
                placeholder="Filter components"
                disabled={!components}
                spellCheck={false}
              />
            </div>
            {componentsNotice && <div className="device-terminal-error">{componentsNotice}</div>}
            {components ? (
              <div className="device-components-layout">
                <div className="device-components-summary">
                  <span>{Object.values(components).reduce((sum, list) => sum + (Array.isArray(list) ? list.length : 0), 0)} cached components</span>
                  <span>{kindComponents.length} {fuzzKindPlural} in this view</span>
                </div>
                <div className="device-component-groups">
                  {filteredKindComponents.length ? filteredKindComponents.map((component) => (
                    <div className={`device-component-row${selectedComponentEntry?.name === component.name ? " selected" : ""}`} key={`${fuzzKind}:${component.name}`}>
                      <code title={component.name}>{component.name}</code>
                      {component.exported ? <span className="scan-rules-chip blue">exported</span> : null}
                      {component.permission ? <span className="scan-rules-chip">{component.permission}</span> : null}
                      <button type="button" className="ghost compact" disabled={componentsBusy} onClick={() => launchComponent(fuzzKind, component)}>
                        Launch
                      </button>
                    </div>
                  )) : <span className="note">No {fuzzKind} components cached. Scan the installed package first.</span>}
                </div>
              </div>
            ) : (
              <div className="device-components-empty">
                <strong>No components cached yet.</strong>
                <span>Scan the installed package to cache its activities, services, receivers, and providers. The cache is kept per review or device.</span>
              </div>
            )}
          </div>
        ) : (
          <p className="note">Component scanning is not available for this device.</p>
        )}
      </div>
    </div>
  );
}


function PlaygroundPage({
  onClose,
  embedded = false,
  sessions = [],
  openIds = new Set(),
  onToggleOpen,
  onRefresh,
  maxDevices = 6,
  loading = false,
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [external, setExternal] = useState({ devices: [], adb_server: null, selected_serial: null, error: "" });

  useEffect(() => {
    let active = true;
    const loadExternal = () => {
      getAndroidExternalDevices()
        .then((data) => {
          if (!active) return;
          setExternal({
            devices: Array.isArray(data?.devices) ? data.devices : [],
            adb_server: data?.adb_server || null,
            selected_serial: data?.selected_serial || null,
            error: "",
          });
        })
        .catch((loadError) => {
          if (!active) return;
          setExternal((current) => ({ ...current, devices: [], error: loadError.message || "Could not list external devices." }));
        });
    };
    loadExternal();
    const timer = setInterval(loadExternal, 10000);
    return () => { active = false; clearInterval(timer); };
  }, []);

  const externalSessions = sessions.filter((session) => session.mode === "external");
  const attachedFor = (serial) => externalSessions.find((session) => (session.external_serial || "") === (serial || ""));
  const orphanExternal = externalSessions.filter((session) => !external.devices.some((device) => (device.serial || "") === (session.external_serial || "")));

  async function openExternalSession(session) {
    if (!session.ready) {
      setBusy(`connect:${session.id}`);
      setError("");
      try {
        await startPlaygroundDevice(session.id);
        await onRefresh?.();
      } catch (connectError) {
        setError(connectError.message || "Could not connect the external device.");
        setBusy("");
        return;
      }
      setBusy("");
    }
    onToggleOpen?.(session.id);
  }

  async function connectExternal(device) {
    const serial = String(device.serial || external.selected_serial || "");
    setBusy(`connect:${serial}`);
    setError("");
    try {
      const session = await createPlaygroundDevice(
        device.model || device.product || serial || "External device",
        {
          mode: "external",
          externalAdbServer: external.adb_server || "",
          externalSerial: serial,
          start: true,
        },
      );
      await onRefresh?.();
      if (session?.id) onToggleOpen?.(session.id);
    } catch (connectError) {
      setError(connectError.message || "Could not connect the external device.");
    } finally {
      setBusy("");
    }
  }

  async function controlDevice(session, action) {
    setBusy(`${action}:${session.id}`);
    setError("");
    try {
      if (action === "start") await startPlaygroundDevice(session.id);
      else if (action === "stop") await stopPlaygroundDevice(session.id);
      await onRefresh?.();
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} the device.`);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className={`playground-page${embedded ? " embedded" : ""}`}>
      {!embedded && (
        <div className="preview-head">
          <div>
            <div className="eyebrow">Android devices</div>
            <h2>Android devices</h2>
          </div>
          <button type="button" className="ghost" onClick={onClose}>Close</button>
        </div>
      )}

      <p className="note">{sessions.filter((session) => session.mode !== "external").length} / {maxDevices} emulators</p>

      {error && <div className="alert error">{error}</div>}
      {external.error && <p className="note">{external.error}</p>}

      <div className="device-pool">
        <div className="device-pool-head">
          <strong>External devices</strong>
          <span className="note">{external.adb_server || "configured ADB server"}</span>
        </div>
        {external.devices.length === 0 && !orphanExternal.length ? (
          <p className="note">No external devices are connected. Configure the ADB server and serial in Infrastructure &gt; Runners &gt; External devices.</p>
        ) : null}
        <div className="device-pool-list">
          {external.devices.map((device) => {
            const attached = attachedFor(device.serial);
            return (
              <div className="device-pool-row" key={device.serial || device.product || device.model}>
                <div className="device-pool-main">
                  <strong>{device.model || device.product || device.serial || "External device"}</strong>
                  <span className={`scan-rules-chip ${attached?.ready ? "blue" : "muted"}`}>{attached?.ready ? "connected" : device.state || "available"}</span>
                  <span className="note">{device.serial || external.selected_serial || "serial not reported"}</span>
                  {device.api_level ? <span className="note">API {device.api_level}</span> : null}
                  {device.build ? <span className="note">{device.build}</span> : null}
                </div>
                <div className="device-pool-actions">
                  <button
                    type="button"
                    className="primary compact"
                    disabled={Boolean(busy) || device.accessible === false}
                    onClick={() => (attached ? openExternalSession(attached) : connectExternal(device))}
                  >
                    {device.accessible === false
                      ? "Unavailable"
                      : busy === `connect:${attached?.id || device.serial || external.selected_serial}`
                        ? "Connecting…"
                        : attached ? "Open" : "Connect"}
                  </button>
                </div>
              </div>
            );
          })}
          {orphanExternal.map((session) => (
            <div className="device-pool-row" key={session.id}>
              <div className="device-pool-main">
                <strong>{session.name || "External device"}</strong>
                <span className={`scan-rules-chip ${session.ready ? "blue" : "muted"}`}>{session.status || "unknown"}</span>
                <span className="note">{session.external_serial || session.external_adb_server || "external transport"}</span>
              </div>
              <div className="device-pool-actions">
                <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => openExternalSession(session)}>Open</button>
                <button type="button" className="ghost compact" disabled={Boolean(busy)} onClick={() => { void deletePlaygroundDevice(session.id).then(() => onRefresh?.()); }}>Remove</button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {loading && sessions.length === 0 && <div className="triage-empty">Loading playground...</div>}
      {!loading && sessions.filter((session) => session.mode !== "external").length === 0 && <p className="note">No emulators.</p>}
      <div className="playground-device-list">
        {sessions.filter((session) => session.mode !== "external").map((session) => (
          <div key={session.id} className="playground-device-row">
            <div className="playground-device-main">
              <strong>{session.name}</strong>
              <span className={`scan-rules-chip ${session.ready ? "blue" : "muted"}`}>{session.status || "unknown"}</span>
              <span className="note">API {session.api_level || "—"} · {session.mode || "emulator"}</span>
              {session.mode === "external" ? (
                <span className="note">
                  {session.external_adb_server || "local ADB"}{session.external_serial ? ` · ${session.external_serial}` : ""}
                </span>
              ) : null}
              {session.rooted && <span className="note">rooted</span>}
              {session.stats?.proxy ? <span className="note">proxy {session.stats.proxy}</span> : null}
              {session.stats?.mitm?.capture_count ? <span className="note">{session.stats.mitm.capture_count} flows</span> : null}
              {session.stats?.memory?.rss_mb ? <span className="note">{session.stats.memory.rss_mb} MB</span> : null}
              {session.ready && session.adb_host_port ? (
                <span className="playground-connect">
                  <code>adb connect 127.0.0.1:{session.adb_host_port}</code>
                  <code>scrcpy -s 127.0.0.1:{session.adb_host_port}</code>
                </span>
              ) : null}
            </div>
            <div className="playground-device-actions">
              {session.ready ? (
                <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => controlDevice(session, "stop")}>
                  {busy === `stop:${session.id}` ? "Stopping…" : "Stop"}
                </button>
              ) : session.booting ? (
                <button type="button" className="secondary compact" disabled>Booting…</button>
              ) : (
                <button type="button" className="primary compact" disabled={Boolean(busy)} onClick={() => controlDevice(session, "start")}>
                  {busy === `start:${session.id}` ? "Starting…" : "Start"}
                </button>
              )}
              <button type="button" className="secondary compact" onClick={() => onToggleOpen?.(session.id)}>
                {openIds.has(session.id) ? "Close" : "Open"}
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}


function PlaygroundDeviceCard({ session: initialSession, onChanged, floating = false, onClose = null, index = 0 }) {
  const [session, setSession] = useState(initialSession);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [restarting, setRestarting] = useState(false);
  const [imageUrl, setImageUrl] = useState("");
  const [installing, setInstalling] = useState(false);
  const [uninstalling, setUninstalling] = useState(false);
  const [installedPackages, setInstalledPackages] = useState([]);
  const [selectedPackage, setSelectedPackage] = useState(initialSession.package_name || "");
  const [text, setText] = useState("");
  const [adbCommand, setAdbCommand] = useState("shell getprop ro.build.version.sdk");
  const [adbBusy, setAdbBusy] = useState(false);
  const [adbHistory, setAdbHistory] = useState([]);
  const [rootBusy, setRootBusy] = useState(false);
  const [tapMarker, setTapMarker] = useState(null);
  const [swipeLine, setSwipeLine] = useState(null);
  const [screenWidth, setScreenWidth] = useState(320);
  const [unpin, setUnpin] = useState(null);
  const [screenDetached, setScreenDetached] = useState(false);
  const [scanBusy, setScanBusy] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState("");
  const [showScan, setShowScan] = useState(false);
  const [allowStateChanging, setAllowStateChanging] = useState(false);
  const [scanModules, setScanModules] = useState(() => new Set(ANDROID_SCAN_MODULES.filter((module) => module.default).map((module) => module.id)));
  const [textNotice, setTextNotice] = useState("");
  const imageRef = useRef(null);
  const pointerRef = useRef(null);
  const urlRef = useRef("");
  const frameBusy = useRef(false);
  const scanRecorded = useRef(false);
  const scanRecordRef = useRef(true);
  const id = initialSession.id;
  const externalDevice = session.mode === "external";
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!scanBusy) return undefined;
    let cancelled = false;
    const tick = async () => {
      try {
        const next = await getPlaygroundScan(id);
        if (cancelled) return;
        setScanResult(next);
        if (next?.status && next.status !== "running") {
          setScanBusy(false);
          if (!scanRecorded.current) {
            scanRecorded.current = true;
            if (scanRecordRef.current) {
              const modules = next.modules || [];
              const findings = next.findings || [];
              void addPlaygroundActivity(id, {
                kind: "module",
                label: "Android scan result",
                command: `automated checks (${modules.length} modules)`,
                stdout: JSON.stringify({
                  status: next.status,
                  modules: modules.map((module) => ({ id: module.id, status: module.status, reason: module.reason || null })),
                  findings: findings.map((finding) => ({ title: finding.title, severity: finding.severity })),
                }, null, 2),
                status: next.status,
              }).catch(() => {});
            }
          }
        }
      } catch (pollError) {
        if (cancelled) return;
        setScanError(pollError.message || "Could not read the Android check status.");
        setScanBusy(false);
      }
    };
    tick();
    const timer = setInterval(tick, 2000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [scanBusy, id]);

  const ready = Boolean(session.ready);
  const booting = Boolean(session.booting);
  const playgroundActions = (
    <>
      <button type="button" className="ghost compact" disabled={busy || restarting || ready || booting} onClick={start}>Start</button>
      <button type="button" className="ghost compact" disabled={busy || restarting || !ready} onClick={stop}>Stop</button>
      <button type="button" className="ghost compact" disabled={busy || restarting} onClick={restart}>Restart</button>
    </>
  );

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const next = await getPlaygroundDevice(id);
        if (!cancelled && next) {
          setSession(next);
          setError("");
        }
      } catch (statusError) {
        if (cancelled) return;
        // The session may have been deleted (here or in another tab). Close
        // the window instead of leaving a dead device on screen.
        if (statusError?.status === 404 || statusError?.status === 410) {
          onCloseRef.current?.();
          return;
        }
        setError(statusError.message || "Could not read the device status.");
      }
    };
    load();
    const timer = setInterval(load, 3000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [id]);

  async function loadFrame() {
    if (frameBusy.current) return false;
    frameBusy.current = true;
    try {
      const blob = await getPlaygroundScreenshot(id);
      const nextUrl = URL.createObjectURL(blob);
      const preload = new Image();
      preload.onload = () => {
        const previous = urlRef.current;
        urlRef.current = nextUrl;
        setImageUrl(nextUrl);
        if (previous) URL.revokeObjectURL(previous);
      };
      preload.onerror = () => URL.revokeObjectURL(nextUrl);
      preload.src = nextUrl;
      return true;
    } catch {
      return false;
    } finally {
      frameBusy.current = false;
    }
  }

  useEffect(() => {
    if (!ready || externalDevice) return undefined;
    let cancelled = false;
    let timer = null;
    const tick = async () => {
      const ok = await loadFrame();
      if (!cancelled) timer = setTimeout(tick, ok ? 1000 : 2000);
    };
    tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [ready, id, externalDevice]);

  useEffect(() => {
    if (!ready) {
      setInstalledPackages([]);
      return;
    }
    loadInstalledPackages();
  }, [ready, id]);

  useEffect(() => () => {
    if (urlRef.current) URL.revokeObjectURL(urlRef.current);
  }, []);

  async function start() {
    setBusy(true);
    setError("");
    try {
      setSession(await startPlaygroundDevice(id));
      onChanged?.();
    } catch (startError) {
      setError(startError.message || "Could not start the device.");
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    setBusy(true);
    setError("");
    try {
      setSession(await stopPlaygroundDevice(id));
      setImageUrl("");
      onChanged?.();
    } catch (stopError) {
      setError(stopError.message || "Could not stop the device.");
    } finally {
      setBusy(false);
    }
  }

  async function restart() {
    setRestarting(true);
    setError("");
    try {
      setSession(await restartPlaygroundDevice(id));
      setImageUrl("");
      onChanged?.();
    } catch (restartError) {
      setError(restartError.message || "Could not restart the device.");
    } finally {
      setRestarting(false);
    }
  }

  async function remove() {
    if (!window.confirm(`Delete "${session.name || "this playground device"}" permanently?`)) return;
    setBusy(true);
    setError("");
    try {
      await deletePlaygroundDevice(id);
      onCloseRef.current?.();
      onChanged?.();
    } catch (deleteError) {
      setError(deleteError.message || "Could not delete the device.");
    } finally {
      setBusy(false);
    }
  }

  async function loadInstalledPackages() {
    try {
      const result = await runPlaygroundExec(id, "adb shell pm list packages -3");
      const packages = String(result?.stdout || "")
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.startsWith("package:"))
        .map((line) => line.slice("package:".length))
        .filter(Boolean);
      setInstalledPackages(packages);
      const preferred = session.package_name && packages.includes(session.package_name)
        ? session.package_name
        : packages[0] || "";
      setSelectedPackage(preferred);
      if (!session.package_name && preferred) {
        try {
          await selectPlaygroundPackage(id, preferred);
          setSession((current) => ({ ...current, package_name: preferred }));
          onChanged?.();
        } catch {
          // The picker still works; selecting an entry retries adoption.
        }
      }
    } catch {
      setInstalledPackages([]);
    }
  }

  async function choosePackage(packageName) {
    setSelectedPackage(packageName);
    if (!packageName) return;
    try {
      await selectPlaygroundPackage(id, packageName);
      setSession((current) => ({ ...current, package_name: packageName }));
      onChanged?.();
    } catch (selectError) {
      setError(selectError.message || "Could not select the installed package.");
    }
  }

  async function installFile(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setInstalling(true);
    setError("");
    try {
      const body = await uploadPlaygroundApk(id, file);
      const result = body?.result || {};
      if (result.error) setError(result.error);
      else if (result.skipped) setError(result.reason || "The APK was not installed.");
      else setError("");
      if (body?.session) setSession(body.session);
      await loadInstalledPackages();
      onChanged?.();
    } catch (installError) {
      setError(installError.message || "Could not install the APK.");
    } finally {
      setInstalling(false);
    }
  }

  async function runScan(selected, stateChanging, record = true) {
    setScanBusy(true);
    setScanError("");
    setScanResult(null);
    scanRecorded.current = false;
    scanRecordRef.current = record;
    try {
      const result = await runPlaygroundScan(id, {
        modules: selected,
        allow_state_changing: Boolean(stateChanging),
      });
      setScanResult(result);
      if (record) {
        void addPlaygroundActivity(id, {
          kind: "module",
          label: selected.length === 1 ? `Module ${selected[0]}` : `Android scan (${selected.length} modules)`,
          command: `modules ${selected.join(",")}${stateChanging ? " --state-changing" : ""}`,
          stdout: JSON.stringify({ modules: selected, allow_state_changing: Boolean(stateChanging), status: result?.status || null }, null, 2),
          status: result?.status || "running",
        }).catch(() => {});
      }
      return result;
    } catch (scanFailure) {
      setScanError(scanFailure.message || "Could not run the Android checks.");
      setScanBusy(false);
    }
  }

  function toggleScanModule(moduleId) {
    setScanModules((current) => {
      const next = new Set(current);
      if (next.has(moduleId)) next.delete(moduleId);
      else next.add(moduleId);
      return next;
    });
  }

  async function uninstall() {
    const packageName = selectedPackage || session.package_name;
    if (!packageName) return;
    if (!window.confirm(`Uninstall ${packageName}?`)) return;
    setUninstalling(true);
    setError("");
    try {
      const result = await runPlaygroundExec(id, `adb uninstall ${packageName}`);
      if (result?.exit_code === 0 && /Success/i.test(result?.stdout || "")) {
        setSession((current) => ({
          ...current,
          package_name: current.package_name === packageName ? null : current.package_name,
          apk_filename: current.package_name === packageName ? null : current.apk_filename,
        }));
        await loadInstalledPackages();
        onChanged?.();
      } else {
        setError(result?.stderr || result?.stdout || "Could not uninstall the app.");
      }
    } catch (uninstallError) {
      setError(uninstallError.message || "Could not uninstall the app.");
    } finally {
      setUninstalling(false);
    }
  }

  async function send(payload) {
    try {
      await sendPlaygroundInput(id, payload);
      setError("");
      setTimeout(() => { loadFrame(); }, 120);
    } catch (inputError) {
      setError(inputError.message || "Could not send input to the device.");
    }
  }

  function pointAt(event) {
    const image = imageRef.current;
    if (!image) return null;
    const mappedWidth = (typeof session !== "undefined" && session?.display_width) || image.naturalWidth || image.width || 720;
    const mappedHeight = (typeof session !== "undefined" && session?.display_height) || image.naturalHeight || image.height || 1280;
    const box = containedImageBox(image, mappedWidth, mappedHeight);
    if (!box || !box.width || !box.height) return null;
    const x = Math.round(((event.clientX - box.left) / box.width) * box.mapWidth);
    const y = Math.round(((event.clientY - box.top) / box.height) * box.mapHeight);
    if (x < 0 || y < 0 || x > box.mapWidth || y > box.mapHeight) return null;
    return { x, y };
  }

  function onPointerDown(event) {
    event.preventDefault();
    event.currentTarget.setPointerCapture?.(event.pointerId);
    const rect = event.currentTarget.getBoundingClientRect();
    const display = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    pointerRef.current = { device: pointAt(event), display };
    setSwipeLine({ x1: display.x, y1: display.y, x2: display.x, y2: display.y });
  }

  function onPointerMove(event) {
    if (!pointerRef.current) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const display = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    setSwipeLine({
      x1: pointerRef.current.display.x,
      y1: pointerRef.current.display.y,
      x2: display.x,
      y2: display.y,
    });
  }

  async function onPointerUp(event) {
    const start = pointerRef.current;
    pointerRef.current = null;
    const endPoint = pointAt(event);
    if (!start?.device || !endPoint) {
      setSwipeLine(null);
      return;
    }
    const rect = event.currentTarget.getBoundingClientRect();
    const display = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    const distance = Math.hypot(endPoint.x - start.device.x, endPoint.y - start.device.y);
    if (distance < 12) {
      setSwipeLine(null);
      setTapMarker({ id: Date.now(), ...display });
      setTimeout(() => setTapMarker(null), 350);
      await send({ action: "tap", x: endPoint.x, y: endPoint.y });
    } else {
      setSwipeLine({ x1: start.display.x, y1: start.display.y, x2: display.x, y2: display.y });
      setTimeout(() => setSwipeLine(null), 300);
      await send({ action: "swipe", x1: start.device.x, y1: start.device.y, x2: endPoint.x, y2: endPoint.y, duration: 300 });
    }
  }

  function onPointerCancel() {
    pointerRef.current = null;
    setSwipeLine(null);
  }

  async function submitText(event) {
    event.preventDefault();
    const value = text.trim();
    if (!value) return;
    await send({ action: "text", text: value });
    setText("");
    setTextNotice("Sent to device");
    setTimeout(() => setTextNotice(""), 1600);
  }

  async function runAdb(event) {
    event.preventDefault();
    const command = adbCommand.trim();
    if (!command) return;
    setAdbBusy(true);
    setError("");
    try {
      const result = await runPlaygroundAdb(id, command);
      setAdbHistory((current) => [{ command, ...result }, ...current].slice(0, 20));
    } catch (adbError) {
      setAdbHistory((current) => [{
        command,
        stdout: "",
        stderr: adbError.message || "Command failed.",
        exit_code: null,
        ok: false,
      }, ...current].slice(0, 20));
    } finally {
      setAdbBusy(false);
    }
  }

  async function rootDevice() {
    setRootBusy(true);
    setError("");
    try {
      const result = await rootPlaygroundDevice(id);
      setSession((current) => ({ ...current, rooted: Boolean(result?.rooted) }));
      setAdbHistory((current) => [{
        command: "root",
        stdout: result?.stdout || "",
        stderr: result?.stderr || "",
        exit_code: result?.ok ? 0 : 1,
        ok: Boolean(result?.ok),
      }, ...current].slice(0, 20));
    } catch (rootError) {
      setError(rootError.message || "Could not enable root.");
    } finally {
      setRootBusy(false);
    }
  }

  async function unrootDevice() {
    setRootBusy(true);
    setError("");
    try {
      const result = await unrootPlaygroundDevice(id);
      setSession((current) => ({ ...current, rooted: false }));
      setAdbHistory((current) => [{
        command: "unroot",
        stdout: result?.stdout || "",
        stderr: result?.stderr || "",
        exit_code: result?.ok ? 0 : 1,
        ok: Boolean(result?.ok),
      }, ...current].slice(0, 20));
    } catch (rootError) {
      setError(rootError.message || "Could not disable root.");
    } finally {
      setRootBusy(false);
    }
  }

  async function runExec(command) {
    return runPlaygroundExec(id, command);
  }

  async function proxyDevice(action) {
    const result = await setPlaygroundProxy(id, action);
    setSession((current) => ({
      ...current,
      stats: { ...(current.stats || {}), proxy: result?.proxy || null, mitm_running: Boolean(result?.mitm_running) },
    }));
    return result;
  }

  async function setProxyAddress(address) {
    const result = await setPlaygroundProxy(id, "set", address);
    setSession((current) => ({
      ...current,
      stats: { ...(current.stats || {}), proxy: result?.proxy || null, mitm_running: Boolean(result?.mitm_running) },
    }));
    return result;
  }

  async function installCa() {
    return installPlaygroundCa(id);
  }

  async function uploadCa(payload) {
    return uploadPlaygroundCa(id, payload);
  }

  async function fridaDevice(action) {
    const result = await setPlaygroundFrida(id, action);
    setSession((current) => ({
      ...current,
      stats: { ...(current.stats || {}), frida_ready: Boolean(result?.frida_ready) },
    }));
    return result;
  }

  async function unpinDevice(packageArg) {
    const packageName = String(packageArg || "").trim() || session.package_name;
    if (!packageName) throw new Error("Install an APK on this device first, or pass a package: /attack unpin <package>.");
    await setPlaygroundProxy(id, "start");
    await setPlaygroundFrida(id, "start");
    const safe = packageName.replace(/[^A-Za-z0-9._-]/g, "_");
    const log = `/data/frida-logs/frida-unpin-${safe}.log`;
    const command = [
      `mkdir -p /data/frida-logs`,
      `: > ${log}`,
      `pkill -f 'frida -U -f ${packageName}' || true`,
      `pkill -f 'frida -U -n ${packageName}' || true`,
      `adb shell am force-stop ${packageName}`,
      `nohup frida -U -f ${packageName} -l /app/frida/bypass.js -l /app/frida/ssl-unpinning.js -l /app/frida/native-ssl-unpinning.js -q -t 300 > ${log} 2>&1 &`,
    ].join("; ");
    await runPlaygroundExec(id, command);
    const result = { ok: true, package: packageName, log, mode: "spawn" };
    setUnpin(result);
    return result;
  }

  async function stopUnpin() {
    const packageName = unpin?.package || session.package_name;
    if (packageName) {
      await runPlaygroundExec(id, `pkill -f 'frida -U -f ${packageName}' || true; pkill -f 'frida -U -n ${packageName}' || true`);
    }
    setUnpin(null);
    return { ok: true };
  }

  async function readUnpinLog(log) {
    const result = await runPlaygroundExec(id, `tail -n 200 ${log} 2>/dev/null || echo "No unpin log yet."`);
    return { log, tail: result?.stdout || result?.stderr || "" };
  }

  async function scanComponents() {
    const packageName = session.package_name || selectedPackage;
    if (!packageName) throw new Error("Install an APK on this device first.");
    const result = await getPlaygroundComponents(id, packageName);
    return { components: result?.components || result || {} };
  }

  async function launchComponent(payload) {
    if (!session.package_name) throw new Error("Install an APK on this device first.");
    const result = await launchPlaygroundComponent(id, {
      kind: payload.kind,
      name: payload.name,
      authorities: payload.authorities,
    });
    const failed = /Permission Denial|SecurityException|Error:/i.test(`${result?.stdout || ""}\n${result?.stderr || ""}`);
    return { ...result, ok: Boolean(result?.ok) && !failed };
  }

  async function fuzzComponents(kind) {
    return fuzzPlaygroundComponents(id, { kind });
  }

  const screenPane = externalDevice ? null : (
          <div className="device-screen-wrap">
            {ready && imageUrl ? (
              <div className="device-screen-stage">
                <img
                  ref={imageRef}
                  className="device-screen"
                  src={imageUrl}
                  alt="Playground device screen"
                  draggable={false}
                  onPointerDown={onPointerDown}
                  onPointerMove={onPointerMove}
                  onPointerUp={onPointerUp}
                  onPointerCancel={onPointerCancel}
                />
                {swipeLine && (
                  <svg className="device-swipe-line" aria-hidden="true">
                    <line x1={swipeLine.x1} y1={swipeLine.y1} x2={swipeLine.x2} y2={swipeLine.y2} />
                  </svg>
                )}
                {tapMarker && (
                  <span
                    className="device-tap-marker"
                    style={{ left: `${tapMarker.x}px`, top: `${tapMarker.y}px` }}
                  />
                )}
              </div>
            ) : (
              <div className="device-screen-placeholder">{ready ? "Waiting for the first frame…" : "Waiting for the device…"}</div>
            )}
          </div>
  );

  const content = (
    <section className={floating ? "playground-card floating-card" : "playground-card"}>
      <div className="playground-card-head">
        <div>
          <div className="eyebrow">Playground device</div>
          <h3>{session.name || session.id}</h3>
          <p className="note">
            API {session.api_level || "—"} · {session.mode || "emulator"}{session.rooted ? " · rooted" : ""}
          </p>
        </div>
        <div className="playground-card-actions">
          {!floating && <span className={`scan-rules-chip ${ready ? "blue" : "muted"}`}>{session.status || "unknown"}</span>}
          {ready ? (
            <button type="button" className="secondary compact" disabled={busy || restarting} onClick={stop}>
              {busy ? "Stopping…" : "Stop"}
            </button>
          ) : !booting ? (
            <button type="button" className="primary compact" disabled={busy || restarting} onClick={start}>
              {busy ? "Starting…" : "Start"}
            </button>
          ) : null}
          {(ready || booting) && (
            <button type="button" className="secondary compact" disabled={busy || restarting} onClick={restart}>
              {restarting ? "Restarting…" : "Restart"}
            </button>
          )}
        </div>
      </div>
      {error && <div className="alert error">{error}</div>}

      <div className="playground-install">
        <label className="secondary compact playground-file">
          <input type="file" accept=".apk,.apks,.xapk,.apkm" disabled={!ready || installing} onChange={installFile} />
          {installing ? "Installing..." : "Install APK"}
        </label>
        {installedPackages.length > 0 && (
          <select
            className="device-package-select"
            value={selectedPackage}
            onChange={(event) => choosePackage(event.target.value)}
            disabled={!ready || uninstalling}
          >
            {installedPackages.map((packageName) => (
              <option key={packageName} value={packageName}>{packageName}</option>
            ))}
          </select>
        )}
        {installedPackages.length > 0 && (
          <button type="button" className="secondary compact" disabled={!ready || uninstalling || !selectedPackage} onClick={uninstall}>
            {uninstalling ? "Uninstalling…" : "Uninstall"}
          </button>
        )}

      </div>

      <div className="playground-scan">
        <div className="playground-scan-head">
          <span className="device-text-label">Automated checks</span>
          <button type="button" className="ghost compact" onClick={() => setShowScan((value) => !value)}>
            {showScan ? "Hide checks" : "Select checks"}
          </button>
          {scanBusy && (
            <button
              type="button"
              className="ghost compact"
              onClick={async () => {
                try { await cancelPlaygroundScan(id); } catch { /* ignore */ }
              }}
            >
              Stop
            </button>
          )}
        </div>
        {!session.package_name && <span className="note">Install an APK to enable automated checks.</span>}
        {showScan && (
          <div className="playground-scan-grid">
            {ANDROID_SCAN_MODULES.map((module) => (
              <label key={module.id} className="settings-check inline">
                <input
                  type="checkbox"
                  checked={scanModules.has(module.id)}
                  disabled={scanBusy}
                  onChange={() => toggleScanModule(module.id)}
                />
                <span>{module.label}</span>
              </label>
            ))}
            <label className="settings-check inline">
              <input
                type="checkbox"
                checked={allowStateChanging}
                disabled={scanBusy}
                onChange={(event) => setAllowStateChanging(event.target.checked)}
              />
              <span>Allow state-changing tests</span>
            </label>
            <button
              type="button"
              className="secondary compact"
              disabled={!ready || scanBusy || !session.package_name || scanModules.size === 0}
              onClick={() => runScan([...scanModules], allowStateChanging)}
            >
              {scanBusy ? "Running…" : "Run selected"}
            </button>
          </div>
        )}
        {scanError && <div className="alert error">{scanError}</div>}
        {scanResult && (() => {
          const runStatus = scanResult.status || scanResult.result?.status || "idle";
          const runModules = scanResult.modules || scanResult.result?.modules || [];
          const runFindings = scanResult.findings || [];
          const running = runStatus === "running" || scanBusy;
          const total = Number(scanResult.total) || runModules.length || 0;
          const completed = Number(scanResult.completed) || runModules.filter((module) => module.status && module.status !== "queued" && module.status !== "running").length;
          const current = scanResult.current || null;
          const confirmed = runFindings.length || runModules.filter((module) => module.status === "confirmed").length;
          return (
            <div className="playground-scan-result">
              <div className="playground-scan-status">
                <strong>{running ? "Running" : runStatus}</strong>
                <span>{completed}/{total} checks</span>
                {current?.label && <span className="note">Current: {current.label}</span>}
                {confirmed > 0 && <span className="badge danger">{confirmed} confirmed</span>}
              </div>
              {running && (
                <div className="progress-track">
                  <div className="progress-fill" style={{ width: `${total ? Math.min(100, Math.round((completed / total) * 100)) : 4}%` }} />
                </div>
              )}
              <div className="playground-scan-modules">
                {runModules.map((module) => (
                  <div key={module.id} className="playground-scan-module">
                    <span>{module.label || module.id}</span>
                    <span className={`scan-rules-chip ${module.status === "confirmed" ? "blue" : module.status === "failed" ? "muted" : ""}`}>{module.status || "queued"}</span>
                    {module.reason && <small className="note">{module.reason}</small>}
                  </div>
                ))}
              </div>
              {!running && runFindings.length > 0 && (
                <div className="playground-scan-findings">
                  <strong>Confirmed vulnerabilities</strong>
                  {runFindings.map((finding) => (
                    <div key={finding.id} className="playground-scan-finding">
                      <span className={`mini-severity ${finding.severity}`}>{finding.severity}</span>
                      <span>{finding.title}</span>
                    </div>
                  ))}
                </div>
              )}
              {!running && runFindings.length === 0 && (
                <small className="note">No confirmed vulnerabilities in this run. Check the module statuses above for skipped or inconclusive checks.</small>
              )}
            </div>
          );
        })()}
      </div>

      <div className={`playground-layout${screenDetached ? " screen-detached" : ""}${externalDevice ? " external-device" : ""}`} style={{ "--screen-width": `${screenWidth}px` }}>
          {!screenDetached && !externalDevice && screenPane}
          <div className="playground-controls">
            <div className="device-controls-top">
              <div className="device-text-block">
                {externalDevice ? (
                  <>
                    <span className="device-text-label">External device</span>
                    <code className="device-connect-command">{session.external_serial || "configured device"}</code>
                    <span className="note">{session.external_adb_server || "local ADB"} · screen mirroring is not available for external devices</span>
                  </>
                ) : (
                  <>
                    <span className="device-text-label">Connect from this machine</span>
                    {session.adb_host_port ? (
                      <>
                        <code className="device-connect-command">adb connect 127.0.0.1:{session.adb_host_port}</code>
                        <code className="device-connect-command">scrcpy -s 127.0.0.1:{session.adb_host_port}</code>
                      </>
                    ) : (
                      <span className="note">No host port. Recreate this device to get one.</span>
                    )}
                  </>
                )}
              </div>
              <div className="device-control-actions">{playgroundActions}</div>
            </div>
            {!externalDevice && (
              <div className="device-screen-size">
                <span className="device-text-label">Screen</span>
                <input type="range" min="240" max="640" step="20" value={screenWidth} onChange={(event) => setScreenWidth(Number(event.target.value))} />
                <button type="button" className="ghost compact" onClick={() => setScreenDetached((value) => !value)}>
                  {screenDetached ? "Dock screen" : "Detach screen"}
                </button>
              </div>
            )}
            {!externalDevice && (
              <div className="device-keypad">
                <button type="button" className="ghost compact" disabled={!ready} onClick={() => send({ action: "key", keycode: "HOME" })}>Home</button>
                <button type="button" className="ghost compact" disabled={!ready} onClick={() => send({ action: "key", keycode: "BACK" })}>Back</button>
                <button type="button" className="ghost compact" disabled={!ready} onClick={() => send({ action: "key", keycode: "APP_SWITCH" })}>Recents</button>
                <button type="button" className="ghost compact" disabled={!ready} onClick={() => send({ action: "key", keycode: "ENTER" })}>Enter</button>
              </div>
            )}
            {!externalDevice && (
              <div className="device-text-block">
                <span className="device-text-label">Type on device</span>
                <form className="device-text" onSubmit={submitText}>
                  <input
                    type="text"
                    value={text}
                    maxLength={200}
                    placeholder="Tap a field, type, then press Enter"
                    disabled={!ready}
                    onChange={(event) => setText(event.target.value)}
                    onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); submitText(event); } }}
                  />
                  <button type="submit" className="secondary compact" disabled={!ready}>Send</button>
                </form>
                {textNotice && <small className="note">{textNotice}</small>}
              </div>
            )}

            <DeviceTerminal
              ready={ready}
              onAdb={(command) => runPlaygroundAdb(id, command)}
              onExec={runExec}
              onRoot={rootDevice}
              onUnroot={unrootDevice}
              onProxy={proxyDevice}
              onCa={installCa}
              onUploadCa={uploadCa}
              onFrida={fridaDevice}
              onListFridaScripts={() => listPlaygroundFridaScripts(id)}
              onUploadFridaScript={(filename, content) => uploadPlaygroundFridaScript(id, { filename, content })}
              onFridaChain={(pkg, scripts, duration) => startPlaygroundFridaChain(id, { package: pkg, scripts, duration })}
              onFridaStop={(pkg) => stopPlaygroundFridaChain(id, pkg)}
              rooted={Boolean(session.rooted)}
              proxy={session.stats?.proxy || null}
              mitm={session.stats?.mitm || null}
              fridaReady={Boolean(session.stats?.frida_ready)}
              onSetProxy={setProxyAddress}
              onUnpin={unpinDevice}
              onUnpinStop={stopUnpin}
              onUnpinLog={readUnpinLog}
              unpin={unpin}
              onScanComponents={scanComponents}
              onLaunchComponent={launchComponent}
              onFuzzComponents={fuzzComponents}
              componentsCacheKey={`playground:${id}`}
              activityApi={{
                list: () => getPlaygroundActivity(id),
                add: (entry) => addPlaygroundActivity(id, entry),
                clear: () => clearPlaygroundActivity(id),
              }}
              onModule={(moduleId, options) => runScan([moduleId], Boolean(options?.allowStateChanging), false)}
              onModuleStatus={() => getPlaygroundScan(id)}
              defaultPackage={session.package_name || ""}
              defaultRunnerCwd={`/data/playground/${id}`}
              onPull={(devicePath) => pullPlaygroundFile(id, devicePath)}
              fileUrl={(relativePath) => playgroundFileUrl(id, relativePath)}
            />
            <InteractiveTerminal
              scope="playground"
              scopeId={id}
              title={`${session.name || "Playground"} terminal`}
              subtitle="Playground-scoped shell"
              storageKey={`terminal:playground:${id}`}
            />
          </div>
        </div>
    </section>
  );
  const detachedWindow = screenDetached && !externalDevice ? (
    <DeviceWorkspace
      title={`${session.name || "Android device"} screen`}
      status={ready ? "Live" : "Waiting"}
      onClose={() => setScreenDetached(false)}
      index={index + 1}
      storageKey={`playground:${session.id}:screen`}
      className="screen-window"
    >
      <div className="detached-screen-shell">
        <div className="detached-screen-body">{screenPane}</div>
        <DeviceScreenControls disabled={!ready} onKey={(keycode) => send({ action: "key", keycode })} />
      </div>
    </DeviceWorkspace>
  ) : null;

  if (floating) {
    return (
      <>
        <DeviceWorkspace
          title={session.name || "Android device"}
          status={session.status || (ready ? "Ready" : "Stopped")}
          onClose={onClose}
          index={index}
          storageKey={`playground:${session.id}`}
        >
          {content}
        </DeviceWorkspace>
        {detachedWindow}
      </>
    );
  }
  return (
    <>
      {content}
      {detachedWindow}
    </>
  );
}



function scheduleCadenceLabel(schedule) {
  const cadence = ["daily", "weekly"].includes(schedule.cadence) ? schedule.cadence : "interval";
  if (cadence === "interval") return `Every ${schedule.interval_minutes || 60} min`;
  const time = schedule.time_of_day || "02:00";
  const zone = schedule.timezone || "UTC";
  if (cadence === "daily") return `Daily at ${time} ${zone}`;
  const names = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const days = (schedule.days_of_week || []).map((day) => names[day]).filter(Boolean).join(", ");
  return `${days || "Weekly"} at ${time} ${zone}`;
}

function SchedulesPage({ onClose }) {
  const [data, setData] = useState({ schedules: [], scan_speeds: ["deep"], source_dir: "" });
  const [projects, setProjects] = useState([]);
  const [aiSettings, setAiSettings] = useState({});
  const [sourceEntries, setSourceEntries] = useState([]);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [projectQuery, setProjectQuery] = useState("");
  const [form, setForm] = useState({
    name: "",
    project_id: "",
    source_type: "project",
    source_review_id: "",
    repo_url: "",
    branch: "main",
    source_path: "",
    cadence: "interval",
    interval_minutes: 60,
    time_of_day: "02:00",
    days_of_week: [1, 2, 3, 4, 5],
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
    scan_speed: "deep",
    ai_only: false,
    ai_provider: "",
    ai_model: "",
    context_note: "",
  });
  const timezones = (() => {
    try { return Intl.supportedValuesOf("timeZone"); } catch { return ["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London", "Europe/Berlin", "Asia/Tokyo", "Australia/Sydney"]; }
  })();
  const manageableProjects = projects.filter((project) => project.can_manage);
  const filteredProjects = manageableProjects.filter((project) => {
    const needle = projectQuery.trim().toLowerCase();
    if (!needle) return true;
    return `${project.name} ${project.source?.filename || ""}`.toLowerCase().includes(needle);
  });
  const selectedProject = projects.find((project) => project.id === form.project_id) || null;
  const selectedSource = selectedProject?.source || null;
  const visibleModels = form.ai_provider ? modelsForProvider(aiSettings, form.ai_provider) : [];
  useEffect(() => {
    if (!form.ai_provider) return;
    const allowed = modelsForProvider(aiSettings, form.ai_provider);
    if (!allowed.length) return;
    setForm((current) => (current.ai_model && !allowed.some((model) => model.id === current.ai_model)
      ? { ...current, ai_model: "" }
      : current));
  }, [form.ai_provider, form.ai_model, aiSettings]);
  const projectSourceReady = Boolean(selectedSource?.available);
  const sourceReady = form.source_type === "project"
    ? projectSourceReady
    : form.source_type === "git"
      ? Boolean(form.repo_url.trim())
      : Boolean(form.source_path.trim());

  const load = async () => {
    try {
      const [scheduleData, projectList, settings, sources] = await Promise.all([
        listSchedules(),
        listScheduleProjects().catch(() => []),
        getSettings().catch(() => ({})),
        listScheduleSources().catch(() => ({ entries: [] })),
      ]);
      setData(scheduleData);
      setProjects(projectList);
      setAiSettings(settings || {});
      setSourceEntries(Array.isArray(sources.entries) ? sources.entries : []);
      setForm((current) => {
        const project = projectList.find((item) => item.id === current.project_id)
          || projectList.find((item) => item.can_manage)
          || projectList[0];
        const initializing = !current.project_id;
        return {
          ...current,
          project_id: project?.id || "",
          source_type: initializing ? (project?.source?.available ? "project" : "git") : current.source_type,
          source_review_id: current.source_review_id || project?.source?.review_id || "",
          scan_speed: current.scan_speed || scheduleData.scan_speeds?.[0] || "deep",
          ai_provider: current.ai_provider || project?.ai_provider || "",
          ai_model: current.ai_model || project?.ai_model || "",
        };
      });
      setError("");
    } catch (loadError) {
      setError(loadError.message || "Could not load schedules.");
    }
  };

  useEffect(() => {
    load();
    const timer = setInterval(load, 15000);
    return () => clearInterval(timer);
  }, []);

  function chooseProject(projectId) {
    const project = projects.find((item) => item.id === projectId);
    const useProjectSource = Boolean(project?.source?.available);
    setForm((current) => ({
      ...current,
      project_id: projectId,
      source_type: useProjectSource ? "project" : "git",
      source_review_id: project?.source?.review_id || "",
      ai_provider: project?.ai_provider || "",
      ai_model: project?.ai_model || "",
    }));
  }

  async function submit(event) {
    event.preventDefault();
    if (!form.project_id || !selectedProject?.can_manage) {
      setError("Choose a project you can manage. Create a project first with New review.");
      return;
    }
    if (!sourceReady) {
      setError(form.source_type === "project"
        ? "This project has no retained source yet. Upload source to the project first."
        : form.source_type === "git"
          ? "Enter a public repository URL."
          : "Choose a receipt or artifact path.");
      return;
    }
    setBusy("create");
    setError("");
    try {
      await createSchedule({
        ...form,
        name: form.name.trim() || undefined,
        source_review_id: null,
      });
      setForm((current) => ({ ...current, name: "", repo_url: "", source_path: "", context_note: "" }));
      await load();
    } catch (submitError) {
      setError(submitError.message || "Could not create the schedule.");
    } finally {
      setBusy("");
    }
  }

  async function act(schedule, action) {
    setBusy(`${action}:${schedule.id}`);
    setError("");
    try {
      if (action === "run") await runScheduleNow(schedule.id);
      else if (action === "check") await checkScheduleNow(schedule.id);
      else if (action === "toggle") await updateSchedule(schedule.id, { enabled: !schedule.enabled });
      else if (action === "delete") {
        if (!window.confirm(`Delete schedule "${schedule.name}"?`)) return;
        await removeSchedule(schedule.id);
      }
      await load();
    } catch (actionError) {
      setError(actionError.message || `Could not ${action} the schedule.`);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="schedules-page">
      <div className="runner-head">
        <div>
          <div className="eyebrow">Automation</div>
          <h2>Scheduled reviews</h2>
        </div>
        <button type="button" className="ghost compact" onClick={onClose}>Close</button>
      </div>
      {error && <div className="alert error">{error}</div>}
      <p className="note">Attach a cadence to an existing project. Each run queues a fresh review from the project's retained source.</p>

      {manageableProjects.length === 0 ? (
        <div className="alert info">No projects you can manage yet. Create a project with New review, then return here to schedule it.</div>
      ) : (
        <form className="schedule-form" onSubmit={submit}>
          <div className="schedule-section-title schedule-wide">Project</div>
          <label>Name <small>optional</small><input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder={`${selectedProject?.name || "Project"} schedule`} /></label>
          <div className="schedule-wide schedule-project-picker">
            <span>Existing project</span>
            <input value={projectQuery} onChange={(event) => setProjectQuery(event.target.value)} placeholder="Filter projects by name or source file" />
            <div className="schedule-project-options">
              {filteredProjects.length === 0 && <p className="note">No manageable projects match that filter.</p>}
              {filteredProjects.slice(0, 80).map((project) => (
                <button
                  type="button"
                  key={project.id}
                  className={project.id === form.project_id ? "selected" : ""}
                  onClick={() => chooseProject(project.id)}
                >
                  <strong>{project.name}</strong>
                  <small>{project.source?.available ? `source: ${project.source.filename || "retained upload"}` : "no retained source"}</small>
                </button>
              ))}
            </div>
          </div>
          <div className="schedule-wide schedule-project-source">
            <span>Source</span>
            {projectSourceReady ? (
              <p className="note">Latest retained upload: <code>{selectedSource.filename || "source"}</code>{selectedSource.created_at ? ` · ${new Date(selectedSource.created_at).toLocaleString()}` : ""}</p>
            ) : (
              <p className="note">This project has no retained upload. Choose a Git repository or local receipt below.</p>
            )}
          </div>
          <label>Source type
            <select value={form.source_type} onChange={(event) => setForm({ ...form, source_type: event.target.value })}>
              <option value="project" disabled={!projectSourceReady}>Project source{projectSourceReady ? "" : " (no upload)"}</option>
              <option value="git">Git repository</option>
              <option value="receipt">Local receipt / artifact</option>
            </select>
          </label>
          {form.source_type === "git" && (
            <>
              <label className="schedule-wide">Repository URL<input value={form.repo_url} onChange={(event) => setForm({ ...form, repo_url: event.target.value })} placeholder="https://github.com/owner/repo" /></label>
              <label>Branch<input value={form.branch} onChange={(event) => setForm({ ...form, branch: event.target.value })} placeholder="main" /></label>
            </>
          )}
          {form.source_type === "receipt" && (
            <label className="schedule-wide">Receipt / artifact
              <input list="schedule-source-entries" value={form.source_path} onChange={(event) => setForm({ ...form, source_path: event.target.value })} placeholder="app.apk or project-folder" />
              <datalist id="schedule-source-entries">
                {sourceEntries.map((entry) => <option key={entry.path} value={entry.path}>{entry.type === "directory" ? "Directory" : `${entry.size} bytes`}</option>)}
              </datalist>
              <small>Choose a mounted artifact under <code>{data.source_dir || "schedule-sources"}</code>. The scheduler hashes a file, or the file names/sizes/mtimes of a directory, and queues a review only when it changes.</small>
            </label>
          )}
          <div className="schedule-section-title schedule-wide">Schedule</div>
          <label>Schedule type
            <select value={form.cadence} onChange={(event) => setForm({ ...form, cadence: event.target.value })}>
              <option value="interval">Every N minutes</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
          </label>
          {form.cadence === "interval" ? (
            <label>Interval (minutes)<input type="number" min={5} max={10080} value={form.interval_minutes} onChange={(event) => setForm({ ...form, interval_minutes: Number(event.target.value) })} /></label>
          ) : (
            <label>Time of day<input type="time" value={form.time_of_day} onChange={(event) => setForm({ ...form, time_of_day: event.target.value })} /></label>
          )}
          <label>Time zone
            <input list="schedule-timezones" value={form.timezone} onChange={(event) => setForm({ ...form, timezone: event.target.value })} />
            <datalist id="schedule-timezones">{timezones.map((zone) => <option key={zone} value={zone} />)}</datalist>
          </label>
          {form.cadence === "weekly" && (
            <div className="schedule-wide schedule-days">
              <span>Days</span>
              {["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].map((day, index) => (
                <label key={day} className="schedule-check">
                  <input
                    type="checkbox"
                    checked={form.days_of_week.includes(index)}
                    onChange={(event) => setForm({
                      ...form,
                      days_of_week: event.target.checked
                        ? [...new Set([...form.days_of_week, index])].sort((a, b) => a - b)
                        : form.days_of_week.filter((item) => item !== index),
                    })}
                  />
                  {day}
                </label>
              ))}
            </div>
          )}
          <div className="schedule-section-title schedule-wide">AI and context</div>
          <label>Scan speed
            <select value={form.scan_speed} onChange={(event) => setForm({ ...form, scan_speed: event.target.value })}>
              {(data.scan_speeds || []).map((speed) => <option key={speed} value={speed}>{speed}</option>)}
            </select>
          </label>
          <label>AI provider
            <select value={form.ai_provider} onChange={(event) => setForm({ ...form, ai_provider: event.target.value, ai_model: "" })}>
              <option value="">Project default</option>
              {["opencode", "xai", "openai", "ollama"].map((provider) => <option key={provider} value={provider}>{provider}</option>)}
            </select>
          </label>
          <label>AI model
            <select value={form.ai_model} onChange={(event) => setForm({ ...form, ai_model: event.target.value })}>
              <option value="">{form.ai_provider ? "Provider default" : "Project default"}</option>
              {visibleModels.map((model) => <option key={model.id} value={model.id}>{model.name || model.id}</option>)}
            </select>
          </label>
          <label className="schedule-check"><input type="checkbox" checked={form.ai_only} onChange={(event) => setForm({ ...form, ai_only: event.target.checked })} /> AI-only review</label>
          <label className="schedule-wide">Context note<textarea value={form.context_note} onChange={(event) => setForm({ ...form, context_note: event.target.value })} rows={2} /></label>
          <button type="submit" className="primary" disabled={busy === "create" || !form.project_id || !sourceReady}>{busy === "create" ? "Creating…" : "Add schedule"}</button>
        </form>
      )}

      <div className="schedule-list">
        {data.schedules.length === 0 && <p className="note">No schedules yet.</p>}
        {data.schedules.map((schedule) => (
          <div className="schedule-card" key={schedule.id}>
            <div>
              <div className="schedule-card-head">
                <strong>{schedule.name}</strong>
                <span className={`health-pill ${schedule.enabled ? "is-up" : ""}`}>{schedule.enabled ? "enabled" : "disabled"}</span>
                <span className={`health-pill ${schedule.last_status === "error" ? "is-down" : ""}`}>{schedule.last_status || "never"}</span>
              </div>
              <p className="note">{schedule.project_name ? `${schedule.project_name} · ` : ""}{schedule.source_type === "project" ? "project source" : schedule.source_type === "git" ? `${schedule.repo_url} · ${schedule.branch}` : `receipt · ${schedule.source_path}`}</p>
              <p className="note">{scheduleCadenceLabel(schedule)} · {schedule.scan_speed}{schedule.ai_only ? " · AI only" : ""}{schedule.ai_model ? ` · ${schedule.ai_model}` : ""} · next {schedule.next_run_at ? new Date(schedule.next_run_at).toLocaleString() : "—"}</p>
              {schedule.last_error && <p className="error-text">{schedule.last_error}</p>}
              {schedule.last_review_id && <p className="note">Last review: <code>{schedule.last_review_id}</code></p>}
            </div>
            <div className="schedule-actions">
              {schedule.source_type !== "project" && (
                <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => act(schedule, "check")}>{busy === `check:${schedule.id}` ? "Checking…" : "Check now"}</button>
              )}
              <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => act(schedule, "run")}>{busy === `run:${schedule.id}` ? "Queueing…" : schedule.source_type === "project" ? "Queue now" : "Run now"}</button>
              <button type="button" className="ghost compact" disabled={Boolean(busy)} onClick={() => act(schedule, "toggle")}>{schedule.enabled ? "Disable" : "Enable"}</button>
              <button type="button" className="ghost danger compact" disabled={Boolean(busy)} onClick={() => act(schedule, "delete")}>Delete</button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function SystemHealthPage({ onClose }) {
  const [dashboard, setDashboard] = useState(null);
  const [pool, setPool] = useState({ runners: [], pool_size: 3 });
  const [logs, setLogs] = useState("");
  const [logService, setLogService] = useState("android-runner");
  const [busy, setBusy] = useState("");
  const [logsBusy, setLogsBusy] = useState(false);
  const [error, setError] = useState("");

  const resources = dashboard?.resources || {};
  const android = resources.android_runner || {};
  const web = resources.web_runner || {};
  const worker = resources.worker || {};

  const refresh = async () => {
    const results = await Promise.allSettled([
      getDashboard().then((data) => setDashboard(data)),
      getAndroidRunnerPool().then((data) => setPool({ runners: Array.isArray(data?.runners) ? data.runners : [], pool_size: Number(data?.pool_size) || 3 })),
    ]);
    if (results.every((result) => result.status === "rejected")) {
      setError("Could not reach the API.");
    } else {
      setError("");
    }
  };

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => clearInterval(timer);
  }, []);

  async function control(service, action) {
    setBusy(`${service}:${action}`);
    setError("");
    try {
      if (service === "android-runner") {
        if (action === "start") await startAndroidHost();
        else if (action === "stop") await stopAndroidHost();
        else await restartAndroidHost();
      } else {
        if (action === "start") await startWebRunnerHost();
        else if (action === "stop") await stopWebRunnerHost();
        else await restartWebRunnerHost();
      }
      await refresh();
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} ${service}.`);
    } finally {
      setBusy("");
    }
  }

  async function loadLogs(service = logService) {
    setLogsBusy(true);
    try {
      const result = await getRunnerLogs(service, 500);
      setLogs(result.logs || "(no log output)");
      setError("");
    } catch (logError) {
      setLogs(`Could not load logs: ${logError.message || logError}`);
    } finally {
      setLogsBusy(false);
    }
  }

  const runnerCard = (title, state, service, online, detail) => (
    <section className="health-card">
      <div className="health-card-head">
        <h3>{title}</h3>
        <span className={`health-pill ${online ? "is-up" : "is-down"}`}>{online ? "online" : "offline"}</span>
      </div>
      <div className="runner-status-line">
        <span className={`runner-dot ${online ? "up" : "down"}`} />
        <strong>{state}</strong>
      </div>
      <p className="note">{detail || "No detail reported."}</p>
      <div className="runner-actions">
        <button type="button" className="secondary compact" disabled={Boolean(busy) || online} onClick={() => control(service, "start")}>
          {busy === `${service}:start` ? "Starting…" : "Start"}
        </button>
        <button type="button" className="secondary compact" disabled={Boolean(busy) || !online} onClick={() => control(service, "stop")}>
          {busy === `${service}:stop` ? "Stopping…" : "Stop"}
        </button>
        <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => control(service, "restart")}>
          {busy === `${service}:restart` ? "Restarting…" : "Restart"}
        </button>
      </div>
    </section>
  );

  return (
    <div className="system-health">
      <div className="runner-head">
        <div>
          <div className="eyebrow">Operations</div>
          <h2>System health</h2>
        </div>
        <button type="button" className="ghost compact" onClick={onClose}>Close</button>
      </div>
      {error && <div className="alert error">{error}</div>}

      <div className="health-grid">
        <section className="health-card">
          <div className="health-card-head"><h3>API</h3><span className="health-pill is-up">online</span></div>
          <p className="note">Storage: {resources.storage || "unknown"}</p>
          <p className="note">RSS: {resources.api?.rss_mb || "—"} MB · Heap: {resources.api?.heap_used_mb || "—"} MB</p>
          <p className="note">Uptime: {resources.api?.uptime_seconds ? `${Math.floor(resources.api.uptime_seconds / 60)}m` : "—"}</p>
        </section>
        <section className="health-card">
          <div className="health-card-head"><h3>Worker</h3><span className={`health-pill ${worker.state === "idle" || worker.status === "online" ? "is-up" : ""}`}>{worker.state || worker.status || "unknown"}</span></div>
          <p className="note">{worker.detail || "Background review worker."}</p>
          <p className="note">Queue: {resources.queue?.active ?? 0} active · {resources.queue?.pending ?? 0} pending</p>
        </section>
        {runnerCard(
          "Android runner",
          android.ready ? "Android runner is ready" : android.instance_state === "running" ? "Android runner is running" : "Android runner is offline",
          "android-runner",
          android.instance_state === "running" || android.ready,
          android.detail,
        )}
        {runnerCard(
          "Web runner",
          web.online ? "Web runner is online" : "Web runner is offline",
          "web-runner",
          Boolean(web.online),
          web.detail || `${Number(web.active_runs) || 0} active run(s).`,
        )}
        <section className="health-card">
          <div className="health-card-head"><h3>Browser runner</h3><span className={`health-pill ${resources.browser_runner?.online ? "is-up" : ""}`}>{resources.browser_runner?.online ? "online" : "offline"}</span></div>
          <p className="note">{resources.browser_runner?.detail || "Playwright browser runner for dynamic verification."}</p>
        </section>
        <section className="health-card">
          <div className="health-card-head"><h3>Runner pool</h3><span className="health-pill">{pool.runners.filter((item) => ["ready", "booting", "idle"].includes(item.status)).length} / {pool.pool_size}</span></div>
          {pool.runners.length === 0 ? <p className="note">No managed runners active.</p> : pool.runners.map((item) => (
            <p className="note" key={item.id || item.name}>
              {item.review_name || "Runner"} · {item.status} · API {item.api_level || "—"}
            </p>
          ))}
        </section>
      </div>

      <section className="health-logs">
        <div className="device-pool-head">
          <strong>Runner logs</strong>
          <div className="runner-log-actions">
            <select value={logService} onChange={(event) => setLogService(event.target.value)}>
              <option value="android-runner">Android runner</option>
              <option value="web-runner">Web runner</option>
            </select>
            <button type="button" className="secondary compact" disabled={logsBusy} onClick={() => loadLogs()}>
              {logsBusy ? "Loading…" : "Load logs"}
            </button>
          </div>
        </div>
        <VaultMarkedPre className="runner-log-output" text={logs || "Load a runner log to inspect startup and request failures."} />
      </section>
    </div>
  );
}

function AndroidRunnerPage({ onClose }) {
  const [runner, setRunner] = useState(null);
  const [webRunner, setWebRunner] = useState(null);
  const [devices, setDevices] = useState([]);
  const [maxDevices, setMaxDevices] = useState(6);
  const [pool, setPool] = useState({ runners: [], pool_size: 3, max_devices: 6 });
  const [externalDevices, setExternalDevices] = useState([]);
  const [externalMeta, setExternalMeta] = useState({ external_configured: false, adb_server: null, selected_serial: null });
  const [externalForm, setExternalForm] = useState({ adb_server: "", serial: "" });
  const externalTouched = useRef(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [form, setForm] = useState({ name: "", api_level: 34, mode: "emulator", external_adb_server: "", external_serial: "" });

  const loadRunner = () => getDashboard()
    .then((data) => {
      setRunner(data.resources?.android_runner || {});
      setWebRunner(data.resources?.web_runner || {});
    });

  const loadDevices = () => listPlaygroundDevices()
    .then((data) => {
      setDevices(Array.isArray(data?.sessions) ? data.sessions : []);
      if (Number(data?.max_devices) > 0) setMaxDevices(Number(data.max_devices));
    });

  const loadPool = () => getAndroidRunnerPool()
    .then((data) => setPool({ runners: Array.isArray(data?.runners) ? data.runners : [], pool_size: Number(data?.pool_size) || 3, max_devices: Number(data?.max_devices) || maxDevices }));

  const loadExternalDevices = () => getAndroidExternalDevices()
    .then((data) => {
      setExternalDevices(Array.isArray(data?.devices) ? data.devices : []);
      setExternalMeta({
        external_configured: Boolean(data?.external_configured),
        adb_server: data?.adb_server || null,
        selected_serial: data?.selected_serial || null,
      });
      if (!externalTouched.current) {
        setExternalForm({
          adb_server: data?.adb_server || "",
          serial: data?.selected_serial || "",
        });
      }
    })
    .catch((deviceError) => {
      const unavailable = deviceError?.status === 503
        || deviceError?.status === 404
        || /not configured/i.test(String(deviceError?.message || ""));
      setExternalDevices([]);
      setExternalMeta({
        external_configured: false,
        adb_server: null,
        selected_serial: null,
        error: unavailable ? null : (deviceError.message || "Could not list external devices."),
      });
    });

  const refreshAll = async () => {
    const results = await Promise.allSettled([loadRunner(), loadDevices(), loadPool(), loadExternalDevices()]);
    const failed = results.filter((result) => result.status === "rejected");
    setError(failed.length === results.length ? "Could not reach the API. Check the API container and retry." : "");
  };

  useEffect(() => {
    refreshAll();
    const timer = setInterval(refreshAll, 5000);
    return () => clearInterval(timer);
  }, []);

  async function restartRunner() {
    setBusy("host:restart");
    setError("");
    try {
      await restartAndroidHost();
      await loadRunner();
    } catch (controlError) {
      setError(controlError.message || "Could not restart the Android runner.");
    } finally {
      setBusy("");
    }
  }

  async function controlAndroidRunner(action) {
    setBusy(`android:${action}`);
    setError("");
    try {
      if (action === "start") await startAndroidHost();
      else if (action === "stop") await stopAndroidHost();
      else if (action === "restart") await restartAndroidHost();
      else await resetAndroidRunnerDevice();
      await loadRunner();
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} the Android runner.`);
    } finally {
      setBusy("");
    }
  }

  async function saveExternalDevices(event) {
    event.preventDefault();
    setBusy("external:save");
    setError("");
    try {
      const data = await saveAndroidExternalDevices({
        adb_server: externalForm.adb_server.trim(),
        serial: externalForm.serial.trim(),
      });
      setExternalDevices(Array.isArray(data?.devices) ? data.devices : []);
      setExternalMeta({
        external_configured: Boolean(data?.external_configured),
        adb_server: data?.adb_server || null,
        selected_serial: data?.selected_serial || null,
      });
      externalTouched.current = false;
      setExternalForm({
        adb_server: data?.adb_server || externalForm.adb_server.trim(),
        serial: data?.selected_serial || externalForm.serial.trim(),
      });
    } catch (controlError) {
      setError(controlError.message || "Could not configure external devices.");
    } finally {
      setBusy("");
    }
  }

  async function controlWebRunner(action) {
    setBusy(`web:${action}`);
    setError("");
    try {
      if (action === "start") await startWebRunnerHost();
      else if (action === "stop") await stopWebRunnerHost();
      else await restartWebRunnerHost();
      await loadRunner();
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} the web runner.`);
    } finally {
      setBusy("");
    }
  }

  async function controlPoolRunner(item, action) {
    const key = `pool:${item.name}:${action}`;
    setBusy(key);
    setError("");
    try {
      const data = await controlAndroidRunnerPool(item.name, action);
      setPool((current) => ({
        ...current,
        runners: Array.isArray(data?.runners) ? data.runners : current.runners,
      }));
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} ${item.name}.`);
    } finally {
      setBusy("");
    }
  }

  async function deviceControl(device, action) {
    if (action === "delete" && !window.confirm(`Delete "${device.name}" and its AVD?`)) return;
    setBusy(`${action}:${device.id}`);
    setError("");
    try {
      if (action === "start") await startPlaygroundDevice(device.id);
      else if (action === "stop") await stopPlaygroundDevice(device.id);
      else if (action === "restart") await restartPlaygroundDevice(device.id);
      else if (action === "delete") await deletePlaygroundDevice(device.id);
      await loadDevices();
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} the device.`);
    } finally {
      setBusy("");
    }
  }

  async function createDevice(event) {
    event.preventDefault();
    setBusy("create");
    setError("");
    try {
      await createPlaygroundDevice(form.name, {
        apiLevel: form.api_level,
        mode: form.mode,
        externalAdbServer: form.external_adb_server,
        externalSerial: form.external_serial,
      });
      setForm({ name: "", api_level: 34, mode: "emulator", external_adb_server: "", external_serial: "" });
      await loadDevices();
    } catch (createError) {
      setError(createError.message || "Could not create the device.");
    } finally {
      setBusy("");
    }
  }

  const hostState = runner?.instance_state || (runner?.configured ? "unknown" : "not configured");
  const hostUp = hostState === "running";
  const hostBusy = ["pending", "stopping", "shutting-down"].includes(hostState);
  const poolRows = pool.runners || [];
  const poolActive = poolRows.filter((item) => ["ready", "booting", "idle"].includes(item.status)).length;

  return (
    <div className="android-runner-page">
      <div className="runner-head">
        <div>
          <div className="eyebrow">Infrastructure</div>
          <h2>Runners</h2>
        </div>
        <button type="button" className="ghost compact" onClick={onClose}>Close</button>
      </div>
      {error && <div className="alert error">{error}</div>}

      <div className="device-pool">
        <div className="device-pool-head">
          <strong>Android runner</strong>
          <span className="note">{hostState}</span>
        </div>
        <div className="runner-status-line">
          <span className={`runner-dot ${hostUp ? "up" : hostBusy ? "busy" : "down"}`} />
          <strong>{hostUp ? "Android runner is running" : hostBusy ? "Android runner is starting" : "Android runner is offline"}</strong>
        </div>
        <p className="note">{runner?.detail || (runner?.configured ? `Local Docker runner${runner?.ready ? " · emulator ready" : runner?.booting ? " · emulator booting" : ""}.` : "Android runner is not configured.")}</p>
        <div className="runner-actions">
          <button type="button" className="secondary compact" disabled={Boolean(busy) || hostUp} onClick={() => controlAndroidRunner("start")}>
            {busy === "android:start" ? "Starting…" : "Start"}
          </button>
          <button type="button" className="secondary compact" disabled={Boolean(busy) || !hostUp} onClick={() => controlAndroidRunner("stop")}>
            {busy === "android:stop" ? "Stopping…" : "Stop"}
          </button>
          <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => controlAndroidRunner("restart")}>
            {busy === "android:restart" ? "Restarting…" : "Restart"}
          </button>
          <button type="button" className="secondary compact" disabled={Boolean(busy) || !hostUp} onClick={() => controlAndroidRunner("reset")}>
            {busy === "android:reset" ? "Resetting…" : "Reset"}
          </button>
        </div>
      </div>

      <div className="device-pool">
        <div className="device-pool-head">
          <strong>Web runner</strong>
          <span className="note">{webRunner?.configured ? (webRunner.online ? "online" : "offline") : "not configured"}</span>
        </div>
        <div className="runner-status-line">
          <span className={`runner-dot ${webRunner?.online ? "up" : "down"}`} />
          <strong>{webRunner?.configured ? (webRunner.online ? "Web runner is online" : "Web runner is offline") : "Web runner is not configured"}</strong>
        </div>
        <p className="note">{webRunner?.detail || (webRunner?.online ? `${Number(webRunner.active_runs) || 0} active run${Number(webRunner.active_runs) === 1 ? "" : "s"}.` : "The web runner handles web, API, and proxy mutation scans.")}</p>
        <div className="runner-actions">
          <button type="button" className="secondary compact" disabled={Boolean(busy) || webRunner?.online} onClick={() => controlWebRunner("start")}>
            {busy === "web:start" ? "Starting…" : "Start"}
          </button>
          <button type="button" className="secondary compact" disabled={Boolean(busy) || !webRunner?.online} onClick={() => controlWebRunner("stop")}>
            {busy === "web:stop" ? "Stopping…" : "Stop"}
          </button>
          <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => controlWebRunner("restart")}>
            {busy === "web:restart" ? "Restarting…" : "Restart"}
          </button>
        </div>
      </div>

      <div className="device-pool">
        <div className="device-pool-head">
          <strong>Runner pool</strong>
          <span className="note">{poolActive} / {pool.pool_size || 3} active</span>
        </div>
        {poolRows.length === 0 && <p className="note">No managed runners. They start on demand and are reused only for their review.</p>}
        <div className="device-pool-list">
          {poolRows.map((item) => (
            <div key={item.id || item.name} className="device-pool-row">
              <div className="device-pool-main">
                <strong>{item.review_name || (item.warm ? "Warm runner" : "Unassigned runner")}</strong>
                <span className={`scan-rules-chip ${item.status === "ready" ? "blue" : item.status === "booting" ? "warn" : "muted"}`}>{item.status}</span>
                <span className="note">{item.name}</span>
                <span className="note">API {item.api_level || "—"} · {item.playstore || item.mode === "playstore" ? "Play Store" : "AOSP emulator"}</span>
                {item.detail && <span className="note">{item.detail}</span>}
                {item.created_at && <span className="note">Created {new Date(item.created_at).toLocaleString()}</span>}
              </div>
              <div className="runner-actions">
                <button type="button" className="secondary compact" disabled={Boolean(busy) || item.status !== "down"} onClick={() => controlPoolRunner(item, "start")}>
                  {busy === `pool:${item.name}:start` ? "Starting…" : "Start"}
                </button>
                <button type="button" className="secondary compact" disabled={Boolean(busy) || item.status === "down"} onClick={() => controlPoolRunner(item, "stop")}>
                  {busy === `pool:${item.name}:stop` ? "Stopping…" : "Stop"}
                </button>
                <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => controlPoolRunner(item, "restart")}>
                  {busy === `pool:${item.name}:restart` ? "Restarting…" : "Restart"}
                </button>
                <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => controlPoolRunner(item, "reset")}>
                  {busy === `pool:${item.name}:reset` ? "Resetting…" : "Reset"}
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="device-pool">
        <div className="device-pool-head">
          <strong>External devices</strong>
          <span className="note">
            {externalDevices.length} detected
            {externalMeta.adb_server ? ` · ${externalMeta.adb_server}` : ""}
          </span>
        </div>
        <form className="external-device-config" onSubmit={saveExternalDevices}>
          <label>
            <span>Host ADB address</span>
            <input
              type="text"
              value={externalForm.adb_server}
              placeholder="host.docker.internal:5037"
              disabled={Boolean(busy)}
              onChange={(event) => {
                externalTouched.current = true;
                setExternalForm((current) => ({ ...current, adb_server: event.target.value }));
              }}
            />
          </label>
          <label>
            <span>Serial</span>
            <input
              type="text"
              value={externalForm.serial}
              placeholder="emulator-5554"
              disabled={Boolean(busy)}
              onChange={(event) => {
                externalTouched.current = true;
                setExternalForm((current) => ({ ...current, serial: event.target.value }));
              }}
            />
          </label>
          <div className="external-device-config-actions">
            <button type="submit" className="primary compact" disabled={Boolean(busy)}>
              {busy === "external:save" ? "Detecting…" : "Save & detect"}
            </button>
            <button
              type="button"
              className="secondary compact"
              disabled={Boolean(busy)}
              onClick={() => {
                externalTouched.current = true;
                setExternalForm((current) => ({ ...current, adb_server: "host.docker.internal:5037" }));
              }}
            >
              Use this host
            </button>
          </div>
        </form>
        <p className="note external-device-help">
          External mode uses the runner container's ADB server. Start host ADB with
          <code>adb -a -P 5037 nodaemon server</code>, then use
          <code>host.docker.internal:5037</code>. Docker resolves that name to this machine;
          on a non-Docker Desktop host, use the host's LAN address and allow port 5037.
        </p>
        {externalMeta.error && <p className="note">{externalMeta.error}</p>}
        {!externalMeta.error && !externalMeta.external_configured && (
          <p className="note">External device mode is not configured. Set the external ADB server and serial to list accessible devices.</p>
        )}
        {externalMeta.external_configured && externalDevices.length === 0 && (
          <p className="note">No devices are visible on the external ADB server. Connect a device and authorize USB debugging.</p>
        )}
        <div className="device-pool-list">
          {externalDevices.map((item) => (
            <div key={item.serial} className="device-pool-row">
              <div className="device-pool-main">
                <strong>{item.model || item.serial}</strong>
                <span className={`scan-rules-chip ${item.accessible ? "blue" : "warn"}`}>{item.state}</span>
                {item.selected && <span className="scan-rules-chip muted">selected</span>}
                <span className="note">{item.serial}</span>
                <span className="note">
                  {[item.manufacturer, item.product || item.device, item.api_level ? `API ${item.api_level}` : null, item.release ? `Android ${item.release}` : null]
                    .filter(Boolean)
                    .join(" · ") || "Android device"}
                </span>
                {item.leased_review_id && <span className="note">Leased to review {String(item.leased_review_id).slice(0, 8)}…</span>}
                <span className="note">{item.error || item.note}</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="device-pool">
        <div className="device-pool-head">
          <strong>Playground devices</strong>
          <span className="note">{devices.length} / {maxDevices}</span>
        </div>
        <form className="device-pool-create" onSubmit={createDevice}>
          <input
            type="text"
            value={form.name}
            maxLength={80}
            placeholder="Device name"
            onChange={(event) => setForm((current) => ({ ...current, name: event.target.value }))}
          />
          <select value={form.mode} onChange={(event) => setForm((current) => ({ ...current, mode: event.target.value }))}>
            <option value="emulator">Emulator</option>
            <option value="playstore">Play Store</option>
          </select>
          <select value={form.api_level} onChange={(event) => setForm((current) => ({ ...current, api_level: Number(event.target.value) }))}>
            {ANDROID_API_LEVELS.map((level) => (
              <option key={level} value={level}>API {level}</option>
            ))}
          </select>
          <button type="submit" className="primary compact" disabled={busy === "create" || devices.length >= maxDevices}>
            {busy === "create" ? "Creating…" : "Create device"}
          </button>
        </form>
        {devices.length === 0 && <p className="note">No devices. Create one above.</p>}
        <div className="device-pool-list">
          {devices.map((device) => {
            const stats = device.stats || {};
            const memory = stats.memory?.rss_mb ? `${stats.memory.rss_mb} MB` : "";
            return (
              <div key={device.id} className="device-pool-row">
                <div className="device-pool-main">
                  <strong>{device.name}</strong>
                  <span className={`scan-rules-chip ${device.ready ? "blue" : "muted"}`}>{device.status || "unknown"}</span>
                  <span className="note">API {device.api_level || "—"} · {device.mode || "emulator"}</span>
                  {device.mode === "external" ? (
                    <span className="note">{device.external_adb_server || "local ADB"}{device.external_serial ? ` · ${device.external_serial}` : ""}</span>
                  ) : null}
                  {device.rooted && <span className="note">rooted</span>}
                  {stats.active_runs ? <span className="note">{stats.active_runs} active</span> : null}
                  {memory && <span className="note">{memory}</span>}
                  {device.apk_filename && <span className="note">{device.apk_filename}</span>}
                </div>
                <div className="device-pool-actions">
                  {device.ready ? (
                    <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => deviceControl(device, "stop")}>
                      {busy === `stop:${device.id}` ? "Stopping…" : "Stop"}
                    </button>
                  ) : device.booting ? (
                    <button type="button" className="secondary compact" disabled>Booting…</button>
                  ) : (
                    <button type="button" className="primary compact" disabled={Boolean(busy)} onClick={() => deviceControl(device, "start")}>
                      {busy === `start:${device.id}` ? "Starting…" : "Start"}
                    </button>
                  )}
                  <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => deviceControl(device, "restart")}>
                    {busy === `restart:${device.id}` ? "Restarting…" : "Restart"}
                  </button>
                  <button type="button" className="ghost danger compact" disabled={Boolean(busy)} onClick={() => deviceControl(device, "delete")}>
                    Delete
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}


function VaultIcon({ name }) {
  if (name === "eye") {
    return (
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z" />
        <circle cx="12" cy="12" r="3" />
      </svg>
    );
  }
  if (name === "copy") {
    return (
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <rect x="9" y="9" width="12" height="12" rx="2" />
        <path d="M5 15V5a2 2 0 0 1 2-2h10" />
      </svg>
    );
  }
  if (name === "trash") {
    return (
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M3 6h18" />
        <path d="M8 6V4h8v2" />
        <path d="M19 6l-1 14H6L5 6" />
        <path d="M10 11v6M14 11v6" />
      </svg>
    );
  }
  if (name === "check") {
    return (
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="m5 13 4 4L19 7" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 3v12" />
      <path d="m7 10 5 5 5-5" />
      <path d="M5 21h14" />
    </svg>
  );
}

function vaultLocation(entry) {
  const meta = entry.metadata || {};
  if (meta.apk_source) return `APK · ${meta.apk_source}`;
  if (meta.ios_source) return `iOS · ${meta.ios_source}`;
  if (meta.path) {
    const lineNumber = Number(meta.line);
    return `${meta.path}${Number.isFinite(lineNumber) && lineNumber > 0 ? `:${lineNumber}` : ""}`;
  }
  if (meta.tag) return `logcat ${meta.tag}`;
  if (meta.module) return `module ${meta.module}`;
  if (meta.host) return meta.host;
  if (entry.source === "runtime") return "Android runtime evidence (no file path)";
  return entry.source || "source not recorded";
}

function isApkArtifactPath(value) {
  const text = String(value || "");
  if (/^(?:assets|res\/raw)\//i.test(text)) return true;
  return /^(?:AndroidManifest\.xml|classes\d*\.dex|resources\.arsc|META-INF(?:\/|\s)|upload\.(?:zip|apk)|[^/]+\.(?:apk|aab|apks|xapk|apkm))$/i.test(text);
}

// Evidence produced from the sanitized AI workspace uses apk-facts/... paths.
// Map them to the artifact names the reviewer can actually open.
function normalizeEvidencePath(value, apkReview = false) {
  const text = String(value || "");
  if (/^apk-facts\/AndroidManifest\.xml$/i.test(text)) return "AndroidManifest.xml";
  if (/^apk-facts\/dex-strings\.txt$/i.test(text)) return "classes.dex";
  if (/^apk-facts\/certificates\.txt$/i.test(text)) return "META-INF signing certificate";
  if (/^apk-facts\/(?:apk-facts\.json|apk-assessment\.txt|secret-hits\.txt|res\/values\/strings\.xml)(?:#.*)?$/i.test(text)) return "upload.zip";
  // Decoded APK resources are not part of the source tree. Send the reviewer to
  // the APK explorer instead of a dead source-viewer link.
  if (apkReview && /^res\/(?:values|xml|layout|drawable|raw)\//i.test(text)) return "upload.zip";
  return text;
}

function looksLikeSourcePath(value) {
  const text = String(value || "").replace(/\\/g, "/").replace(/^\/+/, "").trim();
  if (!text || /\s/.test(text)) return false;
  if (/^(?:https?|content):\/\//i.test(text)) return false;
  if (/^(?:\/data\/|data\/)/i.test(text)) return false;
  if (/^(?:^Row:\s*\d+|_id=)/i.test(text)) return false;
  if (/^(?:res|assets|unknown|lib|sources|smali|smali_classes\d*|src|app|java|kotlin)\//i.test(text)) return true;
  return /\.(?:java|kt|kts|smali|xml|json|txt|md|html|js|mjs|cjs|ts|tsx|css|gradle|properties|yml|yaml|sql|sh|bat|ps1|pro|cfg|ini|conf|plist|swift|cs|go|rb|php|py)\b/i.test(text);
}

function vaultSourceHref(entry, reviewId) {
  if (!reviewId) return null;
  const meta = entry?.metadata || {};
  if (meta.artifact_path && (entry.kind === "database" || /\.db$/i.test(String(entry.label || "")))) {
    return `/api/vault/${encodeURIComponent(entry.id)}/download`;
  }
  if (entry.source === "android-network" || /network/i.test(String(entry.source || ""))) return null;
  let source = meta.path || meta.apk_source || "";
  let line = Number(meta.line || 0) || 1;
  // Legacy APK vault entries stored the line in apk_source as path:line.
  if (!meta.path && source) {
    const match = String(source).match(/^(.*):(\d+)$/);
    if (match) {
      source = match[1];
      line = Number(match[2]) || line;
    }
  }
  if (!source || isApkArtifactPath(source) || !looksLikeSourcePath(source)) return null;
  return sourceViewerUrl(reviewId, source, line, null);
}

function vaultSourceTitle(entry) {
  const meta = entry?.metadata || {};
  if (meta.artifact_path && (entry.kind === "database" || /\.db$/i.test(String(entry.label || "")))) {
    return "Download this database artifact";
  }
  return "Open this location in the source viewer";
}

function vaultMethod(entry) {
  const meta = entry.metadata || {};
  const parts = [meta.detector || entry.source];
  if (meta.confidence) parts.push(`${meta.confidence} confidence`);
  if (meta.reason) parts.push(meta.reason);
  return parts.filter(Boolean).join(" · ");
}

function vaultContext(entry) {
  const meta = entry.metadata || {};
  const text = typeof meta.line === "string" ? meta.line : meta.reason || meta.preview || meta.apk_source || "";
  // The source line can contain the secret itself. Keep it masked until the
  // operator explicitly reveals the entry.
  return String(text).replace(/eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/g, "[REDACTED:JWT]");
}

function VaultPanel({ projectId = null, reviewId = null, currentReviewId = null, onOpenReview, live = false }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [values, setValues] = useState({});
  const [openIds, setOpenIds] = useState(new Set());
  const [selectedIds, setSelectedIds] = useState(new Set());
  const [confirmBulk, setConfirmBulk] = useState(false);
  const [detailsId, setDetailsId] = useState("");
  const [copiedId, setCopiedId] = useState("");
  const [addOpen, setAddOpen] = useState(false);
  const [addBusy, setAddBusy] = useState(false);
  const [addError, setAddError] = useState("");
  const [addForm, setAddForm] = useState({ kind: "manual", label: "", value: "" });
  const [query, setQuery] = useState("");
  const [kindFilter, setKindFilter] = useState("all");
  const [page, setPage] = useState(0);
  const pageSize = 50;

  const load = () => getVault({ projectId, reviewId })
    .then(setData)
    .catch((loadError) => setError(loadError.message || String(loadError)));

  useEffect(() => {
    if (!live) return undefined;
    const timer = setInterval(() => {
      getVault({ projectId, reviewId }).then(setData).catch(() => {});
    }, 4000);
    return () => clearInterval(timer);
  }, [live, projectId, reviewId]);

  useEffect(() => {
    setData(null);
    setError("");
    setValues({});
    setOpenIds(new Set());
    setSelectedIds(new Set());
    setConfirmBulk(false);
    setDetailsId("");
    setCopiedId("");
    load();
  }, [projectId, reviewId]);

  const entries = data?.entries || [];
  const scopedToReview = Boolean(reviewId);
  const scopeLabel = scopedToReview ? "this scan" : "this project";
  const isFileEntry = (entry) => entry.encoding === "artifact"
    || entry.encoding === "base64"
    || /file|binary|database/i.test(String(entry.kind || ""))
    || String(entry.source || "") === "file";
  const account = (entry) => vaultAccount(entry) || "—";
  const detail = (entry) => {
    const meta = entry.metadata || {};
    const token = meta.token || {};
    const parts = [];
    if (entry.label && entry.label !== account(entry)) parts.push(entry.label);
    if (token.role || meta.role) parts.push(token.role || meta.role);
    if (token.expires_at || meta.expires_at) {
      parts.push(`expires ${new Date(token.expires_at || meta.expires_at).toLocaleString()}`);
    }
    if (meta.credential_type) parts.push(meta.credential_type);
    if (meta.method) parts.push(meta.method);
    if (meta.host) parts.push(meta.host);
    if (meta.path) parts.push(meta.path);
    if (!parts.length) return meta.path || entry.review_label || entry.source || "";
    return parts.filter(Boolean).join(" · ");
  };
  const host = (entry) => entry.metadata?.host || entry.project_name || entry.review_label || "—";
  const invalid = (entry) => entry.metadata?.invalid === true
    || String(entry.metadata?.status || entry.metadata?.validation || "").toLowerCase() === "invalid";
  const kinds = [...new Set(entries.map((entry) => entry.kind || "secret"))].sort();
  const visibleEntries = sortVaultEntriesBySec(entries.filter((entry) => {
    if (kindFilter !== "all" && (entry.kind || "secret") !== kindFilter) return false;
    if (!query.trim()) return true;
    const needle = query.trim().toLowerCase();
    return `${vaultSecCode(entry)} ${account(entry)} ${entry.kind || ""} ${entry.source || ""} ${detail(entry)} ${host(entry)} ${entry.metadata?.placeholder || ""} ${entry.metadata?.command || ""} ${entry.metadata?.line || ""}`.toLowerCase().includes(needle);
  }));
  const pageCount = Math.max(1, Math.ceil(visibleEntries.length / pageSize));
  const pageEntries = visibleEntries.slice(page * pageSize, (page + 1) * pageSize);

  useEffect(() => {
    setPage(0);
  }, [query, kindFilter]);

  useEffect(() => {
    if (page >= pageCount) setPage(Math.max(0, pageCount - 1));
  }, [page, pageCount]);

  async function revealValue(entry) {
    if (Object.prototype.hasOwnProperty.call(values, entry.id)) return values[entry.id];
    const result = await revealVaultEntry(entry.id);
    const value = result.entry?.value ?? "";
    setValues((current) => ({ ...current, [entry.id]: value }));
    return value;
  }

  async function toggle(entry) {
    if (openIds.has(entry.id)) {
      setOpenIds((current) => {
        const next = new Set(current);
        next.delete(entry.id);
        return next;
      });
      return;
    }
    setBusy(true);
    setError("");
    try {
      await revealValue(entry);
      setOpenIds((current) => new Set(current).add(entry.id));
    } catch (revealError) {
      setError(revealError.message || "Could not reveal this value.");
    } finally {
      setBusy(false);
    }
  }

  async function revealAll() {
    // Never decrypt the entire vault in one action. The page is capped at 50
    // rows so the request stays bounded even when a project has hundreds of
    // entries.
    const revealable = pageEntries.filter((entry) => entry.can_reveal && !isFileEntry(entry));
    if (!revealable.length) return;
    setBusy(true);
    setError("");
    try {
      await Promise.all(revealable.map(revealValue));
      setOpenIds(new Set(revealable.map((entry) => entry.id)));
    } catch (revealError) {
      setError(revealError.message || "Could not reveal the vault.");
    } finally {
      setBusy(false);
    }
  }

  function hideAll() {
    setOpenIds(new Set());
  }

  async function copyValue(entry) {
    try {
      const value = await revealValue(entry);
      await navigator.clipboard.writeText(value);
      setCopiedId(entry.id);
      setTimeout(() => setCopiedId(""), 1200);
    } catch (copyError) {
      setError(copyError.message || "Could not copy to the clipboard.");
    }
  }

  async function remove(entry) {
    if (!window.confirm(`Delete "${account(entry)}" permanently? This cannot be undone.`)) return;
    setBusy(true);
    setError("");
    try {
      await deleteVaultEntry(entry.id);
      setData((current) => current ? { ...current, entries: current.entries.filter((item) => item.id !== entry.id) } : current);
      setValues((current) => {
        const next = { ...current };
        delete next[entry.id];
        return next;
      });
      setOpenIds((current) => {
        const next = new Set(current);
        next.delete(entry.id);
        return next;
      });
      setSelectedIds((current) => {
        const next = new Set(current);
        next.delete(entry.id);
        return next;
      });
      if (detailsId === entry.id) setDetailsId("");
    } catch (deleteError) {
      setError(deleteError.message || "Could not delete this entry.");
    } finally {
      setBusy(false);
    }
  }

  function toggleSelect(id) {
    setConfirmBulk(false);
    setSelectedIds((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAll() {
    setConfirmBulk(false);
    setSelectedIds((current) => {
      if (visibleEntries.length && visibleEntries.every((entry) => current.has(entry.id))) {
        const next = new Set(current);
        for (const entry of visibleEntries) next.delete(entry.id);
        return next;
      }
      const next = new Set(current);
      for (const entry of visibleEntries) next.add(entry.id);
      return next;
    });
  }

  async function cleanupTestFixtures() {
    if (!entries.length) return;
    if (!window.confirm("Remove junk, placeholder, test, fixture, example, documentation, sample, and low-confidence decompiled-source high-entropy vault entries? Findings are unaffected.")) return;
    setBusy(true);
    setError("");
    try {
      const result = await cleanupVault(scopedToReview ? { reviewId } : { projectId });
      await load();
      setSelectedIds(new Set());
      setOpenIds(new Set());
      setValues({});
      setError(result.removed ? `Removed ${result.removed} low-value vault entr${result.removed === 1 ? "y" : "ies"}.` : "No low-value vault entries were found.");
    } catch (cleanupError) {
      setError(cleanupError.message || "Could not clean test-fixture vault entries.");
    } finally {
      setBusy(false);
    }
  }

  async function removeSelected() {
    const ids = [...selectedIds];
    if (!ids.length) return;
    setBusy(true);
    setError("");
    setConfirmBulk(false);
    const results = await Promise.allSettled(ids.map((id) => deleteVaultEntry(id)));
    const removed = new Set(ids.filter((id, index) => results[index].status === "fulfilled"));
    setData((current) => current ? {
      ...current,
      entries: current.entries.filter((entry) => !removed.has(entry.id)),
    } : current);
    setValues((current) => {
      const next = { ...current };
      for (const id of removed) delete next[id];
      return next;
    });
    setOpenIds((current) => new Set([...current].filter((id) => !removed.has(id))));
    setSelectedIds((current) => new Set([...current].filter((id) => !removed.has(id))));
    if (detailsId && removed.has(detailsId)) setDetailsId("");
    const failed = ids.length - removed.size;
    if (failed) setError(`${failed} entr${failed === 1 ? "y" : "ies"} could not be deleted.`);
    setBusy(false);
  }

  async function clearScope() {
    if (!entries.length) return;
    if (!window.confirm(`Clear the entire Vault for ${scopeLabel}? This permanently deletes every sealed entry.`)) return;
    setBusy(true);
    setError("");
    try {
      await clearVault(scopedToReview ? { reviewId } : { projectId });
      setData((current) => current ? { ...current, entries: [] } : current);
      setValues({});
      setOpenIds(new Set());
      setCopiedId("");
    } catch (clearError) {
      setError(clearError.message || "Could not clear the vault.");
    } finally {
      setBusy(false);
    }
  }

  async function createManualEntry(event) {
    event.preventDefault();
    if (!addForm.value.trim()) {
      setAddError("Enter a value to store.");
      return;
    }
    setAddBusy(true);
    setAddError("");
    try {
      const result = await addVaultEntry({
        review_id: reviewId || null,
        project_id: projectId || null,
        kind: addForm.kind.trim() || "manual",
        label: addForm.label.trim() || "Manual entry",
        value: addForm.value,
      });
      setAddForm({ kind: "manual", label: "", value: "" });
      setAddOpen(false);
      await load();
      if (result?.entry?.id) setDetailsId(result.entry.id);
    } catch (createError) {
      setAddError(createError.message || "Could not add the vault entry.");
    } finally {
      setAddBusy(false);
    }
  }

  const exportRows = () => [
    ["Vault SEC", "Account", "Kind", "Found", "Host", "Captured", "Secret"],
    ...sortVaultEntriesBySec(entries).map((entry) => [
      vaultSecCode(entry),
      account(entry),
      entry.kind || "",
      vaultLocation(entry),
      host(entry),
      entry.created_at ? new Date(entry.created_at).toISOString() : "",
      values[entry.id] ?? entry.preview ?? "",
    ]),
  ];

  function exportCsv() {
    const csv = exportRows().map((row) => row.map((value) => `"${String(value).replace(/"/g, '""')}"`).join(",")).join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `vault-${reviewId || "scan"}.csv`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  async function copyTsv() {
    const tsv = exportRows().map((row) => row.join("\t")).join("\n");
    try {
      await navigator.clipboard.writeText(tsv);
    } catch {
      setError("Could not copy to the clipboard.");
    }
  }

  return (
    <section className="panel vault-panel">
      <div className="vault-head">
        <strong>Vault</strong>
        <span className="vault-count">
          {entries.length} stored · scan {String(currentReviewId || reviewId || "").slice(0, 8) || "—"} · {openIds.size ? "loaded in this session" : "encrypted until revealed"}
        </span>
      </div>
      {error && <div className="alert error">{error}</div>}
      {data?.enabled === false && (
        <div className="alert warn">
          The encrypted vault requires PostgreSQL. Set <code>DATABASE_URL</code> and restart the API and worker to enable vault capture.
        </div>
      )}
      <div className="vault-toolbar">
        <input
          type="search"
          className="vault-search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Filter label, kind, path…"
          aria-label="Filter vault entries"
        />
        <select className="vault-kind-filter" value={kindFilter} onChange={(event) => setKindFilter(event.target.value)} aria-label="Filter vault by kind">
          <option value="all">All kinds ({entries.length})</option>
          {kinds.map((kind) => <option key={kind} value={kind}>{kind} ({entries.filter((entry) => (entry.kind || "secret") === kind).length})</option>)}
        </select>
        <button type="button" className="secondary compact" disabled={busy || !entries.length} onClick={() => (openIds.size ? hideAll() : revealAll())}>
          {busy ? "Loading…" : openIds.size ? "Hide secrets" : `Reveal page (${Math.min(pageEntries.length, 50)})`}
        </button>
        <button type="button" className="secondary compact" disabled={busy} onClick={() => { setAddOpen((value) => !value); setAddError(""); }}>
          {addOpen ? "Cancel add" : "Add entry"}
        </button>
        <button type="button" className="secondary compact" disabled={busy || !entries.length} onClick={exportCsv}>Export CSV</button>
        <button type="button" className="secondary compact" disabled={busy || !entries.length} onClick={copyTsv}>Copy TSV</button>
        <button type="button" className="ghost compact danger" disabled={busy || !selectedIds.size} onClick={() => setConfirmBulk(true)}>
          Delete selected{selectedIds.size ? ` (${selectedIds.size})` : ""}
        </button>
        <button type="button" className="secondary compact" disabled={busy || !entries.length} onClick={cleanupTestFixtures} title="Remove junk, placeholder, test, fixture, example, documentation, sample, and low-confidence decompiled-source high-entropy values">Clean junk/sample entries</button>
        <button type="button" className="secondary compact" disabled={busy || !entries.length} onClick={clearScope} title="Permanently delete every entry in this scope">Clear vault</button>
      </div>
      {addOpen && (
        <form className="vault-add-form" onSubmit={createManualEntry}>
          <div className="vault-add-fields">
            <input
              type="text"
              placeholder="Label (optional)"
              value={addForm.label}
              maxLength={300}
              onChange={(event) => setAddForm((current) => ({ ...current, label: event.target.value }))}
            />
            <input
              type="text"
              placeholder="Kind (token, password, key…)"
              value={addForm.kind}
              maxLength={120}
              onChange={(event) => setAddForm((current) => ({ ...current, kind: event.target.value }))}
            />
            <textarea
              placeholder="Value to store"
              value={addForm.value}
              onChange={(event) => setAddForm((current) => ({ ...current, value: event.target.value }))}
            />
          </div>
          {addError && <div className="alert error">{addError}</div>}
          <div className="vault-add-actions">
            <button type="submit" className="primary compact" disabled={addBusy}>{addBusy ? "Adding…" : "Add entry"}</button>
            <button type="button" className="ghost compact" onClick={() => { setAddOpen(false); setAddError(""); }}>Cancel</button>
          </div>
        </form>
      )}
      {selectedIds.size > 0 && (
        <div className="vault-selection-bar">
          <strong>{selectedIds.size} selected</strong>
          {confirmBulk ? (
            <>
              <span>Delete permanently? This cannot be undone.</span>
              <button type="button" className="danger compact" disabled={busy} onClick={removeSelected}>
                {busy ? "Deleting…" : `Yes, delete ${selectedIds.size}`}
              </button>
              <button type="button" className="ghost compact" onClick={() => setConfirmBulk(false)}>Cancel</button>
            </>
          ) : (
            <button type="button" className="danger compact" onClick={() => setConfirmBulk(true)}>Delete selected</button>
          )}
          <button
            type="button"
            className="ghost compact"
            onClick={() => { setSelectedIds(new Set()); setConfirmBulk(false); }}
          >
            Clear selection
          </button>
        </div>
      )}
      {!data && !error && <p className="note">Loading…</p>}
      {data && entries.length === 0 && <p className="note">Empty.</p>}
      {entries.length > 0 && visibleEntries.length === 0 && <p className="note">No vault entries match this filter.</p>}
      {visibleEntries.length > 0 && (
        <div className="vault-table" role="table">
          <div className="vault-row vault-head-row" role="row">
            <div className="vault-select vault-head-select">
              <input
                type="checkbox"
                checked={visibleEntries.length > 0 && visibleEntries.every((entry) => selectedIds.has(entry.id))}
                onChange={toggleAll}
                aria-label="Select all vault entries"
              />
              <span>Account</span>
            </div>
            <div>Vault SEC</div>
            <div>Kind</div>
            <div>Found</div>
            <div>Host</div>
            <div>Secret</div>
          </div>
          {pageEntries.map((entry) => {
            const open = openIds.has(entry.id);
            const value = values[entry.id];
            const file = isFileEntry(entry);
            return (
              <React.Fragment key={entry.id}>
                <div className={`vault-row${selectedIds.has(entry.id) ? " selected" : ""}`} role="row">
                  <div className="vault-account vault-select">
                    <input
                      type="checkbox"
                      checked={selectedIds.has(entry.id)}
                      onChange={() => toggleSelect(entry.id)}
                      aria-label={`Select ${account(entry)}`}
                    />
                    <div className="vault-account-body">
                      <code title={account(entry)}>{account(entry)}</code>
                      {detail(entry) && <div className="vault-sub" title={detail(entry)}>{detail(entry)}</div>}
                    </div>
                  </div>
                  <div className="vault-sec">
                    {vaultSecCode(entry) ? (
                      <code title={entry.metadata?.placeholder || vaultSecCode(entry)}>{vaultSecCode(entry)}</code>
                    ) : (
                      <span className="vault-sub">—</span>
                    )}
                  </div>
                  <div className="vault-kind">
                    {entry.kind || "secret"}
                    {invalid(entry) && <div className="vault-invalid">Invalid (tested)</div>}
                    <div className="vault-sub">{entry.source}{entry.size_bytes ? ` · ${formatBytes(entry.size_bytes)}` : ""}</div>
                  </div>
                  <div className="vault-found">
                    {vaultSourceHref(entry, entry.review_id || reviewId || currentReviewId) ? (
                      <a
                        className="vault-found-where"
                        href={vaultSourceHref(entry, entry.review_id || reviewId || currentReviewId)}
                        title={vaultSourceTitle(entry)}
                      >
                        {vaultLocation(entry)}
                      </a>
                    ) : (
                      <span className="vault-found-where" title={vaultLocation(entry)}>{vaultLocation(entry)}</span>
                    )}
                    <div className="vault-sub" title={vaultMethod(entry)}>{vaultMethod(entry)}</div>
                    <button type="button" className="ghost compact" onClick={() => setDetailsId(detailsId === entry.id ? "" : entry.id)}>
                      {detailsId === entry.id ? "Hide details" : "Details"}
                    </button>
                  </div>
                  <div className="vault-host">
                    {host(entry)}
                    <div className="vault-sub">{entry.created_at ? new Date(entry.created_at).toLocaleString() : "—"}</div>
                  </div>
                  <div className="vault-secret">
                    {open ? (
                      <>
                        <code className="vault-secret-value">{value}</code>
                        <button
                          type="button"
                          className="vault-icon-button"
                          title={copiedId === entry.id ? "Copied" : "Copy value"}
                          aria-label="Copy value"
                          onClick={() => copyValue(entry)}
                        >
                          <VaultIcon name={copiedId === entry.id ? "check" : "copy"} />
                        </button>
                        <a className="vault-icon-button" href={vaultDownloadUrl(entry.id)} title="Download value" aria-label="Download value">
                          <VaultIcon name="download" />
                        </a>
                      </>
                    ) : (
                      <>
                        <code className="vault-mask">••••••••</code>
                        {entry.can_reveal && (
                          <a className="vault-icon-button" href={vaultDownloadUrl(entry.id)} title={file ? "Download file" : "Download value"} aria-label={file ? "Download file" : "Download value"}>
                            <VaultIcon name="download" />
                          </a>
                        )}
                        {!file && entry.can_reveal && (
                          <button
                            type="button"
                            className="vault-icon-button"
                            title="Reveal value"
                            aria-label="Reveal value"
                            disabled={busy}
                            onClick={() => toggle(entry)}
                          >
                            <VaultIcon name="eye" />
                          </button>
                        )}
                        {!entry.can_reveal && <span className="note">Restricted</span>}
                      </>
                    )}
                    {entry.can_reveal && (
                      <button
                        type="button"
                        className="vault-icon-button danger"
                        title="Delete entry"
                        aria-label="Delete entry"
                        disabled={busy}
                        onClick={() => remove(entry)}
                      >
                        <VaultIcon name="trash" />
                      </button>
                    )}
                  </div>
                </div>
                {detailsId === entry.id && (
                  <div className="vault-provenance">
                    <div className="vault-provenance-grid">
                      <div><span>Captured</span><strong>{entry.created_at ? new Date(entry.created_at).toLocaleString() : "—"}</strong></div>
                      <div><span>Where</span><strong>{vaultLocation(entry)}</strong></div>
                      <div><span>How</span><strong>{vaultMethod(entry)}</strong></div>
                      <div><span>Source</span><strong>{entry.source || "—"}</strong></div>
                      <div><span>Review</span><strong>{entry.review_label || "—"}</strong></div>
                      <div><span>Module</span><strong>{entry.metadata?.module || "—"}</strong></div>
                      {entry.metadata?.placeholder && (
                        <div><span>Log marker</span><strong><code className="vault-marker">{entry.metadata.placeholder}</code></strong></div>
                      )}
                      {entry.metadata?.command && (
                        <div><span>Command</span><strong><code>{entry.metadata.command}</code></strong></div>
                      )}
                      {Array.isArray(entry.metadata?.occurrences) && entry.metadata.occurrences.length > 1 && (
                        <div>
                          <span>Locations</span>
                          <strong>{entry.metadata.occurrences.map((item) => `${item.path || item.source || "APK"}${item.line ? `:${item.line}` : ""}`).join(" · ")}</strong>
                        </div>
                      )}
                    </div>
                    {entry.metadata?.token?.type === "jwt" && (
                      <details className="vault-jwt" open>
                        <summary>Decoded JWT claims</summary>
                        <div className="vault-provenance-grid">
                          <div><span>Algorithm</span><strong>{entry.metadata.token.algorithm || "—"}</strong></div>
                          <div><span>Issuer</span><strong>{entry.metadata.token.issuer || "—"}</strong></div>
                          <div><span>Audience</span><strong>{entry.metadata.token.audience || "—"}</strong></div>
                          <div><span>Subject / account</span><strong>{entry.metadata.token.subject || entry.metadata.token.account || "—"}</strong></div>
                          <div><span>Role / scope</span><strong>{entry.metadata.token.role || "—"}</strong></div>
                          <div><span>Issued</span><strong>{entry.metadata.token.issued_at ? new Date(entry.metadata.token.issued_at).toLocaleString() : "—"}</strong></div>
                          <div><span>Expires</span><strong>{entry.metadata.token.expires_at ? `${new Date(entry.metadata.token.expires_at).toLocaleString()}${entry.metadata.token.expired ? " (expired)" : ""}` : "—"}</strong></div>
                        </div>
                        <VaultMarkedPre text={JSON.stringify(entry.metadata.token.claims || {}, null, 2)} />
                        {entry.metadata.token.header && (
                          <details>
                            <summary>Header</summary>
                            <VaultMarkedPre text={JSON.stringify(entry.metadata.token.header, null, 2)} />
                          </details>
                        )}
                      </details>
                    )}
                    {vaultContext(entry) && <VaultMarkedPre text={vaultContext(entry)} />}
                    <details>
                      <summary>Raw metadata</summary>
                      <VaultMarkedPre text={JSON.stringify(entry.metadata || {}, null, 2)} />
                    </details>
                  </div>
                )}
              </React.Fragment>
            );
          })}
        </div>
      )}
      {visibleEntries.length > pageSize && (
        <div className="vault-pagination">
          <button type="button" className="secondary compact" disabled={page === 0} onClick={() => setPage((current) => Math.max(0, current - 1))}>Previous</button>
          <span>Page {page + 1} of {pageCount} · {visibleEntries.length} matching</span>
          <button type="button" className="secondary compact" disabled={page + 1 >= pageCount} onClick={() => setPage((current) => Math.min(pageCount - 1, current + 1))}>Next</button>
        </div>
      )}
    </section>
  );
}

const FEEDBACK_DISPOSITIONS = [
  { id: "true_positive", label: "True positive" },
  { id: "false_positive", label: "False positive" },
  { id: "accepted_risk", label: "Accepted risk" },
  { id: "needs_validation", label: "Needs validation" },
];

const FEEDBACK_REASONS = {
  true_positive: [
    ["confirmed_dynamic", "Confirmed dynamically"],
    ["confirmed_manual", "Confirmed manually"],
    ["confirmed_static", "Confirmed by code review"],
  ],
  false_positive: [
    ["sanitizer", "Input is sanitized or encoded"],
    ["authorization", "Authorization is enforced elsewhere"],
    ["unreachable", "Code path is unreachable"],
    ["test_or_fixture", "Test, fixture, or example code"],
    ["generated_or_vendored", "Generated or vendored code"],
    ["third_party", "Third-party dependency behavior"],
    ["rule_mismatch", "Rule does not match the code"],
    ["environment", "Environment-only issue"],
  ],
  accepted_risk: [
    ["accepted_business_risk", "Accepted business risk"],
    ["compensating_control", "Compensating control in place"],
  ],
  needs_validation: [
    ["needs_manual_review", "Needs manual review"],
    ["needs_dynamic_test", "Needs dynamic testing"],
    ["needs_context", "Needs more application context"],
  ],
};

const FEEDBACK_SCOPES = [
  { id: "instance", label: "This finding only" },
  { id: "project", label: "This project" },
  { id: "rule", label: "This rule" },
];

function androidValidationSuggestions(finding) {
  const text = `${finding?.title || ""} ${finding?.description || ""} ${finding?.impact || ""}`;
  const suggestions = [];
  const add = (id, label, reason, manual = false) => {
    if (!suggestions.some((item) => item.id === id)) suggestions.push({ id, label, reason, manual });
  };
  const isContacts = /contacts?|address book/i.test(text);
  if (/exported (?:component|activity|service|receiver|provider)|component reachability|exported .*without permission/i.test(text)) add("components", "Run component reachability", "Launch and query the exported surfaces.");
  if (/deep link|app link|browsable|intent filter/i.test(text)) add("deep_links", "Run deep-link validation", "Exercise exported deep links and App Links.");
  if (/webview|javascript bridge|addjavascriptinterface/i.test(text)) add("webview", "Run WebView hooks", "Observe bridge exposure and URL loading.");
  if (isContacts) {
    add("manual_contacts", "Validate contacts access manually", "Check READ_CONTACTS, observe ContactsContract queries while using the feature, and capture traffic to see whether contact data leaves the device. App-private storage inspection does not cover the system contacts provider.", true);
  } else if (/shared[_ ]?prefs|sqlite|app-private|local storage|databases?|storage/i.test(text)) {
    add("storage_deep", "Run storage inspection", "Inspect app-private databases, preferences, and files.");
  }
  if (/content provider|exported provider|provider-backed/i.test(text) && !isContacts) add("components", "Run component reachability", "Query exported providers and components.");
  if (/logging|pii|logcat/i.test(text)) add("logging", "Run logging hooks", "Observe sensitive values written to logs.");
  if (/trust[- ]all|certificate|tls|ssl|pinning/i.test(text)) add("ssl_pinning", "Run TLS validation", "Observe certificate and pinning behavior.");
  if (/crash|anr|stability/i.test(text)) add("crashes", "Run crash sweep", "Exercise the app and capture crash/ANR evidence.");
  return suggestions.slice(0, 4);
}

function ValueAuditPanel({ review }) {
  const [audit, setAudit] = useState(null);
  const ready = ["completed", "failed"].includes(review.status);
  useEffect(() => {
    if (!ready) {
      setAudit(null);
      return undefined;
    }
    let active = true;
    getValueAudit(review.id)
      .then((next) => { if (active) setAudit(next?.available ? next : null); })
      .catch(() => { if (active) setAudit(null); });
    return () => { active = false; };
  }, [review.id, review.status, review.report_updated_at, ready]);
  const summary = audit?.value_audit;
  if (!summary) return null;
  const excluded = Array.isArray(summary.excluded_finding_paths) ? summary.excluded_finding_paths : [];
  const candidates = Array.isArray(audit.value_candidates) ? audit.value_candidates : [];
  const hitFiles = candidates
    .filter((item) => Number(item.finding_hits) > 0)
    .sort((a, b) => (Number(b.finding_hits) - Number(a.finding_hits)) || (Number(b.valueScore) - Number(a.valueScore)))
    .slice(0, 20);
  return (
    <details className="value-audit-panel">
      <summary>
        Coverage value audit · {summary.valuable_files}/{summary.total_files} high-value files · {summary.findings_on_excluded_files} finding{summary.findings_on_excluded_files === 1 ? "" : "s"} cite excluded files
      </summary>
      <div className="value-audit-counts">
        <span className="value-audit-chip">Threshold {summary.threshold ?? "—"}</span>
        <span className="value-audit-chip">{summary.total_findings} findings audited</span>
        <span className="value-audit-chip">{summary.findings_on_valuable_files} cite high-value files</span>
        <span className={`value-audit-chip${summary.findings_on_excluded_files ? " warn" : ""}`}>{summary.findings_on_excluded_files} cite excluded files</span>
        <span className="value-audit-chip">{summary.valuable_files_with_findings} high-value files with findings</span>
      </div>
      {excluded.length > 0 && (
        <div className="value-audit-block">
          <strong>Excluded files with findings</strong>
          <div className="value-audit-table-wrap">
            <table className="value-audit-table">
              <thead><tr><th>File</th><th>Score</th><th>Reasons</th><th>Findings</th></tr></thead>
              <tbody>
                {excluded.map((item) => (
                  <tr key={item.path}>
                    <td><code>{item.path}</code></td>
                    <td>{item.valueScore}</td>
                    <td>{(item.valueReasons || []).join(" · ") || "—"}</td>
                    <td>{(item.finding_titles || []).join("; ") || (item.finding_ids || []).join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {hitFiles.length > 0 && (
        <div className="value-audit-block">
          <strong>Top files with finding hits</strong>
          <div className="value-audit-table-wrap">
            <table className="value-audit-table">
              <thead><tr><th>File</th><th>Score</th><th>Tier</th><th>Hits</th><th>Reasons</th></tr></thead>
              <tbody>
                {hitFiles.map((item) => (
                  <tr key={item.path}>
                    <td><code>{item.path}</code></td>
                    <td>{item.valueScore}</td>
                    <td>{item.valueTier}</td>
                    <td>{item.finding_hits}</td>
                    <td>{(item.valueReasons || []).join(" · ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </details>
  );
}

function FindingsPanel({ review, onMarkFalsePositive, onBulkMarkFalsePositive, onFindingChanged, onOpenApkExplorer, onRunAndroidModule = null }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);
  const [selectedIds, setSelectedIds] = useState(() => new Set());
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("active");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [editing, setEditing] = useState(false);
  const [editForm, setEditForm] = useState(null);
  const [editBusy, setEditBusy] = useState(false);
  const [editError, setEditError] = useState("");
  const [feedbackInfo, setFeedbackInfo] = useState(null);
  const [feedbackSummary, setFeedbackSummary] = useState(null);
  const [feedbackSuppressions, setFeedbackSuppressions] = useState([]);
  const [feedbackForm, setFeedbackForm] = useState({ disposition: "true_positive", reason_code: "confirmed_static", scope: "instance", confidence: "medium", note: "" });
  const [feedbackBusy, setFeedbackBusy] = useState(false);
  const [feedbackError, setFeedbackError] = useState("");
  const [validationBusy, setValidationBusy] = useState(false);
  const [validationNotice, setValidationNotice] = useState("");
  const [shotFiles, setShotFiles] = useState([]);
  const [shotCaption, setShotCaption] = useState("");
  const live = ["queued", "running", "paused"].includes(review.status);
  const isAndroidReview = Boolean(review.partial?.apk) || review.stack === "Android (APK)" || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""));
  const androidScanStatus = review.android_scan?.status || null;
  const androidBusy = ["running", "queued", "paused"].includes(androidScanStatus);
  const androidPaused = androidScanStatus === "paused";
  const liveFindings = Array.isArray(review.partial?.live_findings) ? review.partial.live_findings : [];

  useEffect(() => {
    let active = true;
    if (live) return undefined;
    getFindings(review.id)
      .then((next) => {
        if (!active) return;
        setData(next);
        setError("");
        const findings = Array.isArray(next.document?.findings) ? next.document.findings : [];
        const first = findings.find((finding) => !finding.false_positive) || findings[0];
        setSelectedId((current) => current || first?.id || null);
      })
      .catch((loadError) => { if (active) setError(loadError.message || "Could not load findings."); });
    return () => { active = false; };
  }, [review.id, review.status, review.report_updated_at, live]);

  const allFindings = live
    ? liveFindings
    : (Array.isArray(data?.document?.findings) ? data.document.findings : []);
  const findings = allFindings.filter((finding) => !finding.baseline);

  useEffect(() => {
    if (selectedId || !findings.length) return;
    const first = findings.find((finding) => !finding.false_positive) || findings[0];
    if (first) setSelectedId(first.id);
  }, [findings, selectedId]);

  useEffect(() => {
    setEditing(false);
    setEditError("");
    setShotFiles([]);
    setShotCaption("");
  }, [selectedId]);

  useEffect(() => {
    let active = true;
    getFeedbackSummary(review.id)
      .then((next) => { if (active) setFeedbackSummary(next || null); })
      .catch(() => { if (active) setFeedbackSummary(null); });
    getFeedbackSuppressions(review.id)
      .then((next) => { if (active) setFeedbackSuppressions(Array.isArray(next) ? next : []); })
      .catch(() => { if (active) setFeedbackSuppressions([]); });
    return () => { active = false; };
  }, [review.id, review.report_updated_at, review.status]);

  useEffect(() => {
    if (!selectedId || live) {
      setFeedbackInfo(null);
      setFeedbackError("");
      return undefined;
    }
    let active = true;
    setFeedbackError("");
    getFindingFeedback(review.id, selectedId)
      .then((next) => {
        if (!active) return;
        setFeedbackInfo(next);
        const existing = next?.feedback;
        const currentFinding = findings.find((item) => item.id === selectedId);
        const fallback = currentFinding?.false_positive ? "false_positive" : "true_positive";
        setFeedbackForm({
          disposition: existing?.disposition || fallback,
          reason_code: existing?.reason_code || (fallback === "false_positive" ? "rule_mismatch" : "confirmed_static"),
          scope: existing?.scope || "instance",
          confidence: existing?.confidence || "medium",
          note: existing?.note || "",
        });
      })
      .catch((nextError) => { if (active) setFeedbackError(nextError.message || "Could not load feedback."); });
    return () => { active = false; };
  }, [review.id, selectedId, live, review.report_updated_at]);

  if (error) return <div className="alert error">{error}</div>;
  if (!live && !data) return null;

  const activeCount = findings.filter((finding) => !finding.false_positive).length;
  const falsePositiveCount = findings.filter((finding) => finding.false_positive).length;
  const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  const dismissedRank = (finding) => (finding.false_positive ? 1 : 0);
  const filtered = findings
    .filter((finding) => severityFilter === "all" || finding.severity === severityFilter)
    .filter((finding) => {
      if (statusFilter === "all") return true;
      if (statusFilter === "active") return !finding.false_positive;
      if (statusFilter === "false_positive") return finding.false_positive;
      if (statusFilter === "validated") return !finding.false_positive && ["confirmed", "partially_confirmed"].includes(finding.status);
      return finding.status === statusFilter;
    })
    .filter((finding) => {
      const text = query.trim().toLowerCase();
      if (!text) return true;
      return `${finding.id} ${finding.title} ${finding.category} ${finding.status}`.toLowerCase().includes(text);
    })
    .sort((a, b) => dismissedRank(a) - dismissedRank(b)
      || (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9)
      || String(a.id).localeCompare(String(b.id)));
  const selected = filtered.find((finding) => finding.id === selectedId) || filtered[0] || null;
  const allVisibleSelected = filtered.length > 0 && filtered.every((finding) => selectedIds.has(finding.id));
  const requiresValidation = (finding) => Boolean(finding.status && finding.status !== "confirmed" && finding.status !== "accepted");
  const confirmedVisible = filtered.filter((finding) => !requiresValidation(finding));
  const validationVisible = filtered.filter(requiresValidation);
  const renderFindingItem = (finding) => (
    <div
      key={finding.id}
      className={`triage-item${selected?.id === finding.id ? " active" : ""}${finding.false_positive ? " dismissed" : ""}`}
      role="button"
      tabIndex={0}
      onClick={() => setSelectedId(finding.id)}
      onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") setSelectedId(finding.id); }}
    >
      <input
        type="checkbox"
        checked={selectedIds.has(finding.id)}
        disabled={live}
        onClick={(event) => event.stopPropagation()}
        onChange={() => toggleSelected(finding.id)}
        aria-label={`Select ${finding.id}`}
      />
      <span className={`mini-severity ${finding.severity}`}>{finding.severity}</span>
      <div>
        <strong>{finding.id} · {finding.title}</strong>
        <small>
          {finding.category || "other"} · {finding.false_positive
            ? "false positive"
            : (finding.ai_validation?.verdict === "downgraded" || finding.severity_downgraded
              ? `confirmed · downgraded to ${finding.severity}`
              : (requiresValidation(finding) ? `requires validation (${String(finding.status).replace(/_/g, " ")})` : "confirmed"))}
          {finding.source ? ` · ${sourceLabel(finding.source)}` : ""}
        </small>
      </div>
    </div>
  );

  function toggleSelected(id) {
    setSelectedIds((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAllVisible() {
    setSelectedIds((current) => {
      const next = new Set(current);
      if (allVisibleSelected) {
        for (const finding of filtered) next.delete(finding.id);
      } else {
        for (const finding of filtered) next.add(finding.id);
      }
      return next;
    });
  }

  async function markOne(finding) {
    let reason = finding.false_positive_reason || "";
    if (!finding.false_positive) {
      const answer = window.prompt(`Why is ${finding.id} a false positive?`, "");
      if (answer === null) return;
      reason = answer.trim();
    }
    setBusy(true);
    await onMarkFalsePositive(review.id, finding.id, !finding.false_positive, reason);
    setBusy(false);
  }

  async function markSelected(falsePositive) {
    if (!selectedIds.size) return;
    let reason = "";
    if (falsePositive) {
      const answer = window.prompt(
        `Why are these ${selectedIds.size} findings false positives?`,
        "",
      );
      if (answer === null) return;
      reason = answer.trim();
    }
    setBusy(true);
    await onBulkMarkFalsePositive(review.id, [...selectedIds], falsePositive, reason);
    setSelectedIds(new Set());
    setBusy(false);
  }

  async function runValidation(moduleId) {
    if (!onRunAndroidModule) return;
    setValidationBusy(true);
    setValidationNotice("");
    try {
      await onRunAndroidModule(moduleId);
      setValidationNotice(`Started Android validation module: ${moduleId}.`);
    } catch (validationError) {
      setValidationNotice(validationError.message || "Could not start validation.");
    } finally {
      setValidationBusy(false);
    }
  }

  async function saveFeedback(override = null) {
    if (!selected) return;
    const payload = override ? { ...feedbackForm, ...override } : feedbackForm;
    setFeedbackBusy(true);
    setFeedbackError("");
    try {
      const next = await saveFindingFeedback(review.id, selected.id, payload);
      if (override) setFeedbackForm((current) => ({ ...current, ...override }));
      setFeedbackInfo(next);
      if (next.summary) setFeedbackSummary(next.summary);
      onFindingChanged?.(next.review);
    } catch (saveError) {
      setFeedbackError(saveError.message || "Could not save feedback.");
    } finally {
      setFeedbackBusy(false);
    }
  }

  function startEdit(finding) {
    setEditing(true);
    setEditError("");
    setShotFiles([]);
    setShotCaption("");
    setEditForm({
      title: finding.title || "",
      severity: finding.severity || "medium",
      description: finding.description || "",
      background: finding.background || "",
      impact: finding.impact || "",
      recommendation: finding.recommendation || "",
      manual_evidence: Array.isArray(finding.manual_evidence) ? finding.manual_evidence.join("\n") : "",
    });
  }

  function stopEdit() {
    setEditing(false);
    setEditError("");
    setShotFiles([]);
    setShotCaption("");
  }

  async function saveEdit() {
    if (!selected || !editForm) return;
    setEditBusy(true);
    setEditError("");
    try {
      const result = await editFinding(review.id, selected.id, {
        ...editForm,
        manual_evidence: editForm.manual_evidence
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter(Boolean),
      });
      onFindingChanged?.(result.review);
      if (shotFiles.length) {
        const uploaded = await uploadFindingScreenshots(review.id, selected.id, shotFiles, shotCaption);
        onFindingChanged?.(uploaded.review);
      }
      setShotFiles([]);
      setShotCaption("");
      setEditing(false);
    } catch (saveError) {
      setEditError(saveError.message || "Could not save the finding.");
    } finally {
      setEditBusy(false);
    }
  }

  async function removeScreenshot(name) {
    if (!selected) return;
    setEditBusy(true);
    setEditError("");
    try {
      const result = await deleteFindingScreenshot(review.id, selected.id, name);
      onFindingChanged?.(result.review);
    } catch (removeError) {
      setEditError(removeError.message || "Could not remove the screenshot.");
    } finally {
      setEditBusy(false);
    }
  }

  return (
    <div className="panel findings-panel">
      <div className="preview-head">
        <div>
          <h3>Finding triage</h3>
          <span>
            {activeCount} active · {falsePositiveCount} false positive{falsePositiveCount === 1 ? "" : "s"}
            {feedbackSummary?.total ? ` · ${feedbackSummary.total} labeled` : ""}
          </span>
        </div>
        <div className="triage-filters">
          <input
            type="search"
            value={query}
            placeholder="Search findings"
            onChange={(event) => setQuery(event.target.value)}
          />
          <select value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="all">All statuses</option>
            <option value="active">Active</option>
            <option value="validated">Confirmed or partial</option>
            <option value="confirmed">Confirmed</option>
            <option value="partially_confirmed">Partially confirmed</option>
            <option value="needs_validation">Needs validation</option>
            <option value="false_positive">False positives</option>
          </select>
        </div>
      </div>
      {error && <div className="alert error">{error}</div>}

      <ValueAuditPanel review={review} />

      {!live && feedbackSummary?.total > 0 && (
        <details className="feedback-summary">
          <summary>Quality feedback · {feedbackSummary.total} labeled · {feedbackSuppressions.length} active suppression{feedbackSuppressions.length === 1 ? "" : "s"}</summary>
          <div className="feedback-summary-counts">
            {Object.entries(feedbackSummary.by_disposition || {}).map(([disposition, count]) => (
              <span key={disposition} className={`feedback-count ${disposition}`}>{disposition.replace(/_/g, " ")}: {count}</span>
            ))}
          </div>
          {Array.isArray(feedbackSummary.rules) && feedbackSummary.rules.length > 0 && (
            <div className="feedback-summary-table-wrap">
              <table className="feedback-summary-table">
                <thead><tr><th>Rule</th><th>Labeled</th><th>True positive</th><th>False positive</th><th>FP rate</th></tr></thead>
                <tbody>
                  {feedbackSummary.rules.slice(0, 20).map((rule) => (
                    <tr key={rule.rule_id}>
                      <td><code>{rule.rule_id}</code></td>
                      <td>{rule.total}</td>
                      <td>{rule.true_positives || 0}</td>
                      <td>{rule.false_positives || 0}</td>
                      <td>{rule.total ? `${Math.round(((rule.false_positives || 0) / rule.total) * 100)}%` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {feedbackSuppressions.length > 0 && (
            <div className="feedback-suppressions">
              <strong>Active suppressions</strong>
              <ul>
                {feedbackSuppressions.slice(0, 10).map((item) => (
                  <li key={item.id}>
                    <code>{item.rule_id}</code> · {item.scope} · {item.reason_code || "no reason"}
                    {item.expires_at ? ` · expires ${new Date(item.expires_at).toLocaleDateString()}` : ""}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </details>
      )}

      {!live && selectedIds.size > 0 && (
        <div className="triage-bulk">
          <span>{selectedIds.size} selected</span>
          <button type="button" className="secondary" disabled={busy} onClick={() => markSelected(true)}>Mark false positive</button>
          <button type="button" className="secondary" disabled={busy} onClick={() => markSelected(false)}>Restore</button>
          <button type="button" className="ghost" onClick={() => setSelectedIds(new Set())}>Clear</button>
        </div>
      )}

      <div className="triage-layout">
        <div className="triage-list">
          <label className="triage-select-all">
            <input type="checkbox" checked={allVisibleSelected} onChange={toggleAllVisible} />
            <span>Select visible ({filtered.length})</span>
          </label>
          {!filtered.length && (
            <div className="triage-empty">
              {live
                ? `No findings yet. This review is in ${review.stage || "pre-scan"}; findings appear here as analysis and probes complete.`
                : error
                  ? `Findings are unavailable: ${error}`
                  : "No findings match these filters."}
            </div>
          )}
          {confirmedVisible.length > 0 && (
            <div className="triage-group-head">
              <span>Confirmed</span>
              <strong>{confirmedVisible.length}</strong>
            </div>
          )}
          {confirmedVisible.map(renderFindingItem)}
          {validationVisible.length > 0 && (
            <div className="triage-group-head requires-validation">
              <span>Requires validation</span>
              <strong>{validationVisible.length}</strong>
            </div>
          )}
          {validationVisible.map(renderFindingItem)}
        </div>

        <div className="triage-detail">
          {!selected && (
            <p className="note">
              {live
                ? "Finding details will appear here as soon as the review produces them."
                : "Select a finding to review it."}
            </p>
          )}
          {selected && (
            <>
              <div className="triage-detail-head">
                <div>
                  <div className="review-meta">
                    <span className={`mini-severity ${selected.severity}`}>{selected.severity}</span>
                    <span className="mono">{selected.id}</span>
                    <span>{selected.category || "other"}</span>
                    {selected.source && (
                      <span>{sourceLabel(selected.source)}</span>
                    )}
                  </div>
                  <h3>{selected.title}</h3>
                </div>
                {!live && (
                  <div className="triage-detail-actions">
                    <button type="button" className="ghost" disabled={busy || editBusy} onClick={() => startEdit(selected)}>
                      Edit
                    </button>
                    <button
                      type="button"
                      className={selected.false_positive ? "secondary" : "ghost"}
                      disabled={busy || editBusy}
                      onClick={() => markOne(selected)}
                    >
                      {selected.false_positive ? "Restore" : "False positive"}
                    </button>
                  </div>
                )}
              </div>

              {selected.severity_adjudication && (
                <div className="finding-severity-basis">
                  <div className="finding-severity-basis-head">
                    <strong>Severity set from artifact evidence</strong>
                    <span className={`badge ${selected.severity === "critical" ? "danger" : selected.severity === "high" ? "warn" : "info"}`}>
                      {selected.severity_adjudication.previous} → {selected.severity_adjudication.severity}
                    </span>
                  </div>
                  <p>{selected.severity_adjudication.basis}</p>
                  {selected.severity_adjudication.effect && (
                    <small>{String(selected.severity_adjudication.effect).replace(/_/g, " ")}</small>
                  )}
                </div>
              )}

              {selected.ai_validation && (
                <div className={`finding-ai-validation ${selected.ai_validation.verdict || "needs_validation"}`}>
                  <div className="finding-ai-validation-head">
                    <div>
                      <div className="finding-ai-validation-title">
                        <h4>{selected.ai_validation.basis === "claim_validation" ? "Validation disposition" : "AI validation"}</h4>
                        <span className={`validation-verdict ${selected.ai_validation.verdict || "needs_validation"}`}>
                          {String(selected.ai_validation.verdict || "needs_validation").replace(/_/g, " ")}
                        </span>
                      </div>
                      <span className="note">
                        {selected.ai_validation.basis ? `Basis: ${String(selected.ai_validation.basis).replace(/_/g, " ")}` : "No basis recorded"}
                        {selected.ai_validation.confidence ? ` · ${selected.ai_validation.confidence} confidence` : ""}
                      </span>
                    </div>
                  </div>
                  {selected.ai_validation.reason && <p>{selected.ai_validation.reason}</p>}
                  {Array.isArray(selected.ai_validation.supporting_evidence) && selected.ai_validation.supporting_evidence.length > 0 && (
                    <div>
                      <strong>Supporting evidence</strong>
                      <ul>{selected.ai_validation.supporting_evidence.map((item, index) => <li key={index}><code>{item}</code></li>)}</ul>
                    </div>
                  )}
                  {Array.isArray(selected.ai_validation.counterevidence) && selected.ai_validation.counterevidence.length > 0 && (
                    <div>
                      <strong>Counterevidence</strong>
                      <ul>{selected.ai_validation.counterevidence.map((item, index) => <li key={index}><code>{item}</code></li>)}</ul>
                    </div>
                  )}
                </div>
              )}

              {Array.isArray(selected.claims) && selected.claims.length > 0 && (() => {
                const supportedClaims = selected.claims.filter((claim) => claim.verdict === "supported");
                const rejectedClaims = selected.claims.filter((claim) => claim.verdict !== "supported");
                const claimItem = (claim) => (
                  <li key={claim.id || claim.statement}>
                    <div className="finding-claim-title">
                      <span className={`claim-verdict ${claim.verdict || "unverified"}`}>{claim.verdict || "unverified"}</span>
                      <strong>{claim.statement}</strong>
                    </div>
                    {claim.reason && <p>{claim.reason}</p>}
                    {claim.upgrade && <p className="note">To strengthen: {claim.upgrade}</p>}
                  </li>
                );
                return (
                  <div className="finding-claims">
                    <div className="finding-claims-head">
                      <h4>Claim validation</h4>
                      <span className="note">
                        {selected.claim_verdict === "partial" && !requiresValidation(selected)
                          ? "confirmed (narrowed)"
                          : (selected.claim_verdict ? String(selected.claim_verdict).replace(/_/g, " ") : "checked")}
                      </span>
                    </div>
                    {supportedClaims.length > 0 && <ul>{supportedClaims.map(claimItem)}</ul>}
                    {rejectedClaims.length > 0 && (
                      <details className="finding-claims-rejected">
                        <summary>Rejected or unverified claims ({rejectedClaims.length})</summary>
                        <ul>{rejectedClaims.map(claimItem)}</ul>
                      </details>
                    )}
                    {Array.isArray(selected.scope_notes) && selected.scope_notes.length > 0 && (
                      <div>
                        <strong>Scope notes</strong>
                        <ul>{selected.scope_notes.map((note, index) => <li key={index}>{note}</li>)}</ul>
                      </div>
                    )}
                    {Array.isArray(selected.related_findings) && selected.related_findings.length > 0 && (
                      <div>
                        <strong>Related finding</strong>
                        <ul>{selected.related_findings.map((related) => <li key={related.id}>{related.id} · {related.title} — {related.reason}</li>)}</ul>
                      </div>
                    )}
                    {Array.isArray(selected.strengthening) && selected.strengthening.length > 0 && (
                      <div>
                        <strong>Next evidence</strong>
                        <ul>{selected.strengthening.map((note, index) => <li key={index}>{note}</li>)}</ul>
                      </div>
                    )}
                  </div>
                );
              })()}

              {editing && editForm && (
                <div className="finding-edit">
                  <div className="finding-edit-grid">
                    <label>
                      <span>Title</span>
                      <input
                        type="text"
                        value={editForm.title}
                        maxLength={300}
                        onChange={(event) => setEditForm((current) => ({ ...current, title: event.target.value }))}
                      />
                    </label>
                    <label>
                      <span>Severity</span>
                      <select
                        value={editForm.severity}
                        onChange={(event) => setEditForm((current) => ({ ...current, severity: event.target.value }))}
                      >
                        <option value="critical">Critical</option>
                        <option value="high">High</option>
                        <option value="medium">Medium</option>
                        <option value="low">Low</option>
                      </select>
                    </label>
                  </div>
                  <label>
                    <span>Description</span>
                    <textarea
                      className="context-input"
                      value={editForm.description}
                      maxLength={8000}
                      placeholder="What was found, where, and why it matters."
                      onChange={(event) => setEditForm((current) => ({ ...current, description: event.target.value }))}
                    />
                  </label>
                  <label>
                    <span>Background</span>
                    <textarea
                      className="context-input"
                      value={editForm.background}
                      maxLength={1200}
                      placeholder="Plain-language explanation of this vulnerability class."
                      onChange={(event) => setEditForm((current) => ({ ...current, background: event.target.value }))}
                    />
                  </label>
                  <label>
                    <span>Impact</span>
                    <textarea
                      className="context-input"
                      value={editForm.impact}
                      maxLength={4000}
                      placeholder="What an attacker or failure could achieve."
                      onChange={(event) => setEditForm((current) => ({ ...current, impact: event.target.value }))}
                    />
                  </label>
                  <label>
                    <span>Recommendation</span>
                    <textarea
                      className="context-input"
                      value={editForm.recommendation}
                      maxLength={4000}
                      placeholder="How to fix or verify the finding."
                      onChange={(event) => setEditForm((current) => ({ ...current, recommendation: event.target.value }))}
                    />
                  </label>
                  <label>
                    <span>Additional evidence <small>one item per line</small></span>
                    <textarea
                      className="context-input"
                      value={editForm.manual_evidence}
                      placeholder="Observed response headers, reproduction notes, or other evidence."
                      onChange={(event) => setEditForm((current) => ({ ...current, manual_evidence: event.target.value }))}
                    />
                  </label>
                  <div className="finding-edit-shots">
                    <span>Screenshots</span>
                    {Array.isArray(selected.screenshots) && selected.screenshots.length > 0 && (
                      <div className="finding-shot-grid">
                        {selected.screenshots.map((shot) => (
                          <figure key={shot.name}>
                            <img src={findingEvidenceUrl(review.id, shot.name)} alt={shot.caption || shot.name} />
                            {shot.caption && <figcaption>{shot.caption}</figcaption>}
                            <button
                              type="button"
                              className="ghost compact"
                              disabled={editBusy}
                              onClick={() => removeScreenshot(shot.name)}
                            >
                              Remove
                            </button>
                          </figure>
                        ))}
                      </div>
                    )}
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/webp,image/gif"
                      multiple
                      disabled={editBusy}
                      onChange={(event) => setShotFiles([...event.target.files])}
                    />
                    <input
                      type="text"
                      placeholder="Screenshot caption (optional)"
                      value={shotCaption}
                      maxLength={300}
                      disabled={editBusy}
                      onChange={(event) => setShotCaption(event.target.value)}
                    />
                    <small>PNG, JPEG, WebP, or GIF · up to 12 MB each · up to 12 per finding.</small>
                  </div>
                  {editError && <div className="alert error">{editError}</div>}
                  <div className="finding-edit-actions">
                    <button type="button" className="primary" disabled={editBusy} onClick={saveEdit}>
                      {editBusy ? "Saving…" : "Save changes"}
                    </button>
                    <button type="button" className="ghost" disabled={editBusy} onClick={stopEdit}>
                      Cancel
                    </button>
                  </div>
                </div>
              )}

              {!editing && (
                <>
              {selected.false_positive && (
                <div className="alert warn">
                  <strong>False positive</strong>
                  <p>
                    {selected.false_positive_reason || "No reason provided"}
                    {selected.false_positive_by ? ` · ${selected.false_positive_by}` : ""}
                  </p>
                </div>
              )}

              {!live && !selected.false_positive && !["confirmed", "accepted_risk", "false_positive"].includes(selected.status) && (
                <div className="finding-feedback">
                  <div className="finding-feedback-head">
                    <div>
                      <h4>Quality feedback</h4>
                      <p className="note">Record whether this is a real finding and why. This drives rule and prompt quality.</p>
                    </div>
                    {feedbackInfo?.fingerprint && <code title="Stable finding fingerprint">{feedbackInfo.fingerprint}</code>}
                  </div>
                  <div className="finding-validation-actions">
                    <button type="button" className="primary compact" disabled={feedbackBusy} onClick={() => saveFeedback({ disposition: "true_positive", reason_code: "confirmed_manual", confidence: "high" })}>
                      Confirm finding
                    </button>
                    <button type="button" className="secondary compact" disabled={feedbackBusy} onClick={() => saveFeedback({ disposition: "needs_validation", reason_code: "needs_manual_review" })}>
                      Needs more validation
                    </button>
                    {selected.feedback?.at && (
                      <span className="note">Validated as {selected.feedback.disposition.replace(/_/g, " ")} · {selected.feedback.reviewer || "user"}</span>
                    )}
                  </div>
                  <div className="finding-feedback-grid">
                    <label>
                      <span>Disposition</span>
                      <select
                        value={feedbackForm.disposition}
                        onChange={(event) => {
                          const disposition = event.target.value;
                          const firstReason = FEEDBACK_REASONS[disposition]?.[0]?.[0] || "";
                          setFeedbackForm((current) => ({ ...current, disposition, reason_code: firstReason }));
                        }}
                      >
                        {FEEDBACK_DISPOSITIONS.map((option) => <option key={option.id} value={option.id}>{option.label}</option>)}
                      </select>
                    </label>
                    <label>
                      <span>Reason</span>
                      <select
                        value={feedbackForm.reason_code}
                        onChange={(event) => setFeedbackForm((current) => ({ ...current, reason_code: event.target.value }))}
                      >
                        {(FEEDBACK_REASONS[feedbackForm.disposition] || []).map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                      </select>
                    </label>
                    <label>
                      <span>Scope</span>
                      <select
                        value={feedbackForm.scope}
                        onChange={(event) => setFeedbackForm((current) => ({ ...current, scope: event.target.value }))}
                      >
                        {FEEDBACK_SCOPES.map((option) => <option key={option.id} value={option.id}>{option.label}</option>)}
                      </select>
                    </label>
                    <label>
                      <span>Confidence</span>
                      <select
                        value={feedbackForm.confidence}
                        onChange={(event) => setFeedbackForm((current) => ({ ...current, confidence: event.target.value }))}
                      >
                        <option value="low">Low</option>
                        <option value="medium">Medium</option>
                        <option value="high">High</option>
                      </select>
                    </label>
                  </div>
                  <label className="finding-feedback-note">
                    <span>Note</span>
                    <textarea
                      value={feedbackForm.note}
                      maxLength={2000}
                      placeholder="Validation evidence, relevant sanitizer, reachability, or business context."
                      onChange={(event) => setFeedbackForm((current) => ({ ...current, note: event.target.value }))}
                    />
                  </label>
                  {feedbackError && <div className="alert error">{feedbackError}</div>}
                  <div className="finding-feedback-actions">
                    <button type="button" className="primary compact" disabled={feedbackBusy} onClick={saveFeedback}>
                      {feedbackBusy ? "Saving…" : "Save feedback"}
                    </button>
                    {feedbackInfo?.feedback?.updated_at && (
                      <span className="note">
                        Last recorded as {feedbackInfo.feedback.disposition.replace(/_/g, " ")}
                        {feedbackInfo.feedback.reviewer ? ` by ${feedbackInfo.feedback.reviewer}` : ""}.
                      </span>
                    )}
                  </div>
                </div>
              )}

              {!live && Array.isArray(feedbackInfo?.similar) && feedbackInfo.similar.length > 0 && (
                <details className="finding-related">
                  <summary>Related findings ({feedbackInfo.similar.length})</summary>
                  <p className="note">Optional variant candidates with the same rule, CWE, source file, or specific terms. These are not validation evidence.</p>
                  <ul>
                    {feedbackInfo.similar.slice(0, 5).map((item) => (
                      <li key={item.id}>
                        <button type="button" className="related-finding-row" onClick={() => setSelectedId(item.id)}>
                          <span className={`mini-severity ${item.severity}`}>{item.severity}</span>
                          <span><strong>{item.id}</strong> {item.title}</span>
                        </button>
                        <small>{item.reasons.join(" · ")}</small>
                      </li>
                    ))}
                  </ul>
                </details>
              )}

              {!live && ["needs_validation", "partially_confirmed"].includes(selected.status) && isAndroidReview && androidValidationSuggestions(selected).length > 0 && (
                <div className="finding-validation">
                  <div>
                    <h4>Suggested dynamic validation</h4>
                    <p className="note">Run the Android module that best exercises this finding. The result is recorded in the scan module history.</p>
                    {!review.android_scan && (
                      <p className="note">
                        Dynamic validation has not started for this review. Start an Android scan to record runtime evidence.
                      </p>
                    )}
                  </div>
                  <div className="finding-validation-actions">
                    {androidValidationSuggestions(selected).map((suggestion) => (
                      suggestion.manual ? (
                        <div key={suggestion.id} className="finding-validation-manual">
                          <strong>{suggestion.label}</strong>
                          <span>{suggestion.reason}</span>
                        </div>
                      ) : (
                        <button
                          key={suggestion.id}
                          type="button"
                          className="secondary compact"
                          disabled={validationBusy || androidBusy || !onRunAndroidModule}
                          title={suggestion.reason}
                          onClick={() => runValidation(suggestion.id)}
                        >
                          {suggestion.label}
                        </button>
                      )
                    ))}
                  </div>
                  {androidBusy && (
                    <p className="note">
                      {androidPaused
                        ? "The Android validation scan is paused. Resume it from Android scanning before starting another module."
                        : "An Android scan is already running. Stop or finish it before starting another module."}
                    </p>
                  )}
                  {validationNotice && <p className="note">{validationNotice}</p>}
                </div>
              )}

              {selected.background && (
                <div className="finding-background">
                  <strong>What this is:</strong> {selected.background}
                </div>
              )}

              {selected.description && (
                <>
                  <h4>Description</h4>
                  <p className="triage-impact">{selected.description}</p>
                </>
              )}

              <p className="triage-impact">{selected.impact || "No impact statement was recorded."}</p>

              <h4>Evidence</h4>
              <ul className="triage-evidence">
                {(selected.evidence || []).slice(0, 6).map((item, index) => {
                  const evidencePath = normalizeEvidencePath(item.path, Boolean(review?.partial?.apk || /^Android/i.test(String(review?.stack || ""))));
                  return (
                    <li key={`${item.path}-${index}`}>
                      {evidencePath && isApkArtifactPath(evidencePath) && typeof onOpenApkExplorer === "function" ? (
                        <button type="button" className="source-evidence-link ghost-link" onClick={() => onOpenApkExplorer(evidencePath)}>
                          <code>{evidencePath}{item.line_start ? `:${item.line_start}` : ""}</code> · Open in APK explorer
                        </button>
                      ) : evidencePath && !isApkArtifactPath(evidencePath) && !/^(?:https?:|android-scan\/|runtime:)/i.test(evidencePath) ? (
                        <a href={sourceViewerUrl(review.id, evidencePath, item.line_start, selected.id)} target="_blank" rel="noreferrer" className="source-evidence-link">
                          <code>{evidencePath}:{item.line_start}{item.line_end && item.line_end !== item.line_start ? `-${item.line_end}` : ""}</code>
                        </a>
                      ) : (
                        <code>{evidencePath}:{item.line_start}{item.line_end && item.line_end !== item.line_start ? `-${item.line_end}` : ""}</code>
                      )}
                      <VaultMarkedPre className="triage-excerpt" text={item.excerpt || "No excerpt was recorded for this evidence item."} />
                      {item.claim && <span className="triage-claim">{item.claim}</span>}
                    </li>
                  );
                })}
              </ul>

              {Array.isArray(selected.manual_evidence) && selected.manual_evidence.length > 0 && (
                <>
                  <h4>Additional evidence</h4>
                  <ul className="triage-manual-evidence">
                    {selected.manual_evidence.map((item, index) => <li key={index}>{item}</li>)}
                  </ul>
                </>
              )}

              {Array.isArray(selected.screenshots) && selected.screenshots.length > 0 && (
                <>
                  <h4>Screenshots</h4>
                  <div className="finding-shot-grid">
                    {selected.screenshots.map((shot) => (
                      <figure key={shot.name}>
                        <a href={findingEvidenceUrl(review.id, shot.name)} target="_blank" rel="noreferrer">
                          <img src={findingEvidenceUrl(review.id, shot.name)} alt={shot.caption || shot.name} />
                        </a>
                        {shot.caption && <figcaption>{shot.caption}</figcaption>}
                      </figure>
                    ))}
                  </div>
                </>
              )}

              <h4>Recommendation</h4>
              <p>{selected.recommendation || "No recommendation was recorded."}</p>

              {selected.remediation?.summary && (
                <RemediationPanel remediation={selected.remediation} Badge={Badge} />
              )}
              {selected.proof_of_concept?.title && !isSyntheticPoc(selected.proof_of_concept) && (
                <div className="finding-poc">
                  <h4>Proof of concept</h4>
                  <p><strong>{selected.proof_of_concept.title}</strong> · {selected.proof_of_concept.status}</p>
                  {selected.proof_of_concept.injection_point && (
                    <>
                      <h5>Vulnerability and injection point</h5>
                      <ul className="clean-list">
                        <li><strong>Class:</strong> {selected.proof_of_concept.vulnerability_class || "Unknown"}</li>
                        {selected.proof_of_concept.cwe && <li><strong>CWE:</strong> {selected.proof_of_concept.cwe}</li>}
                        {selected.proof_of_concept.dbms && <li><strong>DBMS:</strong> {selected.proof_of_concept.dbms}</li>}
                        {selected.proof_of_concept.technique && <li><strong>Technique:</strong> {selected.proof_of_concept.technique}</li>}
                        <li><strong>Parameter:</strong> <code>{selected.proof_of_concept.injection_point.parameter}</code> ({selected.proof_of_concept.injection_point.caller_control || "caller controlled"})</li>
                        <li><strong>Endpoint:</strong> <code>content://{selected.proof_of_concept.injection_point.authority}/{selected.proof_of_concept.injection_point.path}</code></li>
                        {selected.proof_of_concept.injection_point.source_file && (
                          <li><strong>Source:</strong> <code>{selected.proof_of_concept.injection_point.source_file}:{selected.proof_of_concept.injection_point.source_line}</code></li>
                        )}
                        {selected.proof_of_concept.injection_point.query_template && (
                          <li><strong>Query:</strong> <code>{selected.proof_of_concept.injection_point.query_template}</code></li>
                        )}
                      </ul>
                      {selected.proof_of_concept.injection_point.source_code && (
                        <VaultMarkedPre className="triage-excerpt" text={selected.proof_of_concept.injection_point.source_code} />
                      )}
                      {selected.proof_of_concept.payload && (
                        <>
                          <h5>Payload</h5>
                          <VaultMarkedPre className="triage-excerpt" text={selected.proof_of_concept.payload} />
                        </>
                      )}
                      {selected.proof_of_concept.response?.differential && (
                        <>
                          <h5>Differential</h5>
                          <p>{selected.proof_of_concept.response.differential}</p>
                        </>
                      )}
                      {Array.isArray(selected.proof_of_concept.further_exploitation) && selected.proof_of_concept.further_exploitation.length > 0 && (
                        <>
                          <h5>Further exploitation</h5>
                          <ul className="clean-list">
                            {selected.proof_of_concept.further_exploitation.map((item, index) => <li key={index}><code>{item}</code></li>)}
                          </ul>
                        </>
                      )}
                    </>
                  )}
                  {Array.isArray(selected.proof_of_concept.preconditions) && selected.proof_of_concept.preconditions.length > 0 && (
                    <>
                      <h5>Preconditions</h5>
                      <ul className="clean-list">
                        {selected.proof_of_concept.preconditions.map((item, index) => <li key={index}>{item}</li>)}
                      </ul>
                    </>
                  )}
                  {Array.isArray(selected.proof_of_concept.steps) && selected.proof_of_concept.steps.length > 0 && (
                    <>
                      <h5>Steps</h5>
                      <ol className="clean-list">
                        {selected.proof_of_concept.steps.map((item, index) => <li key={index}>{item}</li>)}
                      </ol>
                    </>
                  )}
                  {selected.proof_of_concept.result && (
                    <>
                      <h5>Observed result</h5>
                      <VaultMarkedPre className="triage-excerpt" text={selected.proof_of_concept.result} />
                    </>
                  )}
                  {selected.proof_of_concept.code && (
                    <>
                      <h5>Commands</h5>
                      <VaultMarkedPre className="triage-excerpt" text={selected.proof_of_concept.code} />
                    </>
                  )}
                  {selected.proof_of_concept.expected_vulnerable && (
                    <>
                      <h5>Expected vulnerable behavior</h5>
                      <p>{selected.proof_of_concept.expected_vulnerable}</p>
                    </>
                  )}
                  {selected.proof_of_concept.expected_fixed && (
                    <>
                      <h5>Expected fixed behavior</h5>
                      <p>{selected.proof_of_concept.expected_fixed}</p>
                    </>
                  )}
                </div>
              )}
                </>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}


function proxyHeadersToText(headers = {}) {
  return Object.entries(headers || {}).map(([key, value]) => `${key}: ${value}`).join("\n");
}

function proxyTextToHeaders(text = "") {
  const headers = {};
  for (const line of String(text || "").split(/\r?\n/)) {
    const index = line.indexOf(":");
    if (index <= 0) continue;
    const key = line.slice(0, index).trim();
    const value = line.slice(index + 1).trim();
    if (key) headers[key] = value;
  }
  return headers;
}

function WebProxyPanel({ review }) {
  const [status, setStatus] = useState(null);
  const [flows, setFlows] = useState([]);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [repeater, setRepeater] = useState({ method: "GET", url: "", headers: "", body: "" });
  const [replay, setReplay] = useState(null);
  const [sending, setSending] = useState(false);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const next = await getWebProxyStatus(review.id);
        if (!active) return;
        setStatus(next);
        const data = await getWebProxyFlows(review.id, 500);
        if (!active) return;
        const nextFlows = Array.isArray(data?.flows) ? data.flows : [];
        setFlows(nextFlows);
        setSelected((current) => {
          if (!current) return null;
          return nextFlows.find((flow) => flow.id === current.id) || current;
        });
      } catch (loadError) {
        if (active) setError(loadError.message || "Could not read the web proxy.");
      }
    }
    load();
    const timer = setInterval(load, 3000);
    return () => { active = false; clearInterval(timer); };
  }, [review.id]);

  async function start() {
    setBusy(true);
    setError("");
    try {
      setStatus(await startWebProxy(review.id));
    } catch (startError) {
      setError(startError.message || "Could not start the web proxy.");
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    setBusy(true);
    setError("");
    try {
      setStatus(await stopWebProxy(review.id));
    } catch (stopError) {
      setError(stopError.message || "Could not stop the web proxy.");
    } finally {
      setBusy(false);
    }
  }

  async function clearFlows() {
    setBusy(true);
    setError("");
    try {
      await clearWebProxyFlows(review.id);
      setFlows([]);
      setSelected(null);
      setReplay(null);
    } catch (clearError) {
      setError(clearError.message || "Could not clear the captured requests.");
    } finally {
      setBusy(false);
    }
  }

  function choose(flow) {
    setSelected(flow);
    setReplay(null);
    setRepeater({
      method: flow.method || "GET",
      url: flow.url || "",
      headers: proxyHeadersToText(flow.request_headers),
      body: flow.request_body || "",
    });
  }

  async function sendReplay() {
    if (!selected) return;
    setSending(true);
    setError("");
    try {
      setReplay(await replayWebProxy(review.id, {
        flow_id: selected.id,
        method: repeater.method,
        url: repeater.url,
        headers: proxyTextToHeaders(repeater.headers),
        body: repeater.body,
      }));
    } catch (replayError) {
      setError(replayError.message || "The replay failed.");
    } finally {
      setSending(false);
    }
  }

  const needle = filter.trim().toLowerCase();
  const visible = needle
    ? flows.filter((flow) => `${flow.method} ${flow.url} ${flow.status}`.toLowerCase().includes(needle))
    : flows;
  const active = selected && visible.find((flow) => flow.id === selected.id) ? selected : null;

  return (
    <div className="proxy-panel">
      <div className="proxy-head">
        <div>
          <div className="eyebrow">Intercept proxy</div>
          <h2>Web intercept proxy</h2>
          <p className="note">Start the proxy, configure your browser or device to use it, then browse the target. Captured requests appear here as you interact. Download and trust the proxy CA before inspecting HTTPS.</p>
        </div>
        <div className="proxy-head-actions">
          {status?.running ? (
            <button type="button" className="secondary compact" disabled={busy} onClick={stop}>{busy ? "Stopping…" : "Stop proxy"}</button>
          ) : (
            <button type="button" className="primary compact" disabled={busy} onClick={start}>{busy ? "Starting…" : "Start proxy"}</button>
          )}
          {status?.running && (
            <>
              <a className="secondary compact" href={webProxyCaUrl(review.id)}>Download CA</a>
              <button type="button" className="secondary compact" disabled={busy} onClick={clearFlows}>Clear flows</button>
            </>
          )}
        </div>
      </div>
      {error && <div className="alert error">{error}</div>}
      {status?.running ? (
        <div className="web-proxy-config">
          <div><span>Proxy address</span><strong>{status.proxy_url || `${status.host}:${status.port}`}</strong></div>
          <div><span>Proxy username</span><strong>{status.username || "—"}</strong></div>
          <div><span>Proxy password</span><strong>{status.password || "—"}</strong></div>
          <div><span>CA certificate</span><a href={webProxyCaUrl(review.id)}>Download and trust</a></div>
        </div>
      ) : (
        <div className="proxy-card">
          <h3>Proxy is stopped</h3>
          <p className="note">Start the proxy, set your browser HTTP/HTTPS proxy to the displayed address, trust the CA certificate, then browse the target. This is a live intercept proxy, not the web-scan capture list.</p>
        </div>
      )}
      <div className="proxy-layout">
        <aside className="proxy-sidebar">
          <div className="proxy-sidebar-meta"><span>{visible.length} captured</span><span>{status?.running ? "live" : "stopped"}</span></div>
          <input className="proxy-filter" placeholder="Filter captured requests" value={filter} onChange={(event) => setFilter(event.target.value)} />
          <div className="proxy-rows">
            {visible.length === 0 && (
              <div className="proxy-empty-list">
                <strong>No captured requests</strong>
                <span>{status?.running ? "Use the proxy from your browser to populate this list." : "Start the proxy first."}</span>
              </div>
            )}
            {visible.map((flow) => (
              <button
                type="button"
                className={`proxy-row${active?.id === flow.id ? " is-selected" : ""}`}
                key={flow.id}
                onClick={() => choose(flow)}
              >
                <span className="proxy-method">{flow.method || "?"}</span>
                <span className="proxy-url">{String(flow.url || "").replace(/^https?:\/\//, "")}</span>
                <span className="proxy-status">{flow.status || "—"}</span>
              </button>
            ))}
          </div>
        </aside>
        <main className="proxy-main">
          {!active ? (
            <section className="proxy-card">
              <h3>Select a captured request</h3>
              <p className="note">Click a request to inspect the request and response, or edit it in the repeater below.</p>
            </section>
          ) : (
            <div className="proxy-detail">
              <section className="proxy-card">
                <div className="proxy-detail-head">
                  <div>
                    <div className="eyebrow">Request</div>
                    <h3><span className="proxy-method">{active.method || "?"}</span> {active.url}</h3>
                  </div>
                  <span className="badge">HTTP {active.status || "—"}</span>
                </div>
                <div className="proxy-split">
                  <section>
                    <h5>Request headers</h5>
                    <VaultMarkedPre text={proxyHeadersToText(active.request_headers) || "(none)"} />
                    <h5>Request body</h5>
                    <VaultMarkedPre text={active.request_body || "(empty)"} />
                  </section>
                  <section>
                    <h5>Response headers</h5>
                    <VaultMarkedPre text={proxyHeadersToText(active.response_headers) || "(none)"} />
                    <h5>Response body</h5>
                    <VaultMarkedPre text={active.response_body || "(empty)"} />
                  </section>
                </div>
              </section>
              <section className="proxy-card">
                <h3>Repeater</h3>
                <div className="proxy-repeater-line">
                  <select value={repeater.method} onChange={(event) => setRepeater((current) => ({ ...current, method: event.target.value }))}>
                    {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((method) => <option key={method}>{method}</option>)}
                  </select>
                  <input value={repeater.url} onChange={(event) => setRepeater((current) => ({ ...current, url: event.target.value }))} />
                  <button type="button" className="primary compact" disabled={sending} onClick={sendReplay}>{sending ? "Sending…" : "Send"}</button>
                </div>
                <div className="proxy-split">
                  <section>
                    <h5>Headers</h5>
                    <textarea value={repeater.headers} onChange={(event) => setRepeater((current) => ({ ...current, headers: event.target.value }))} />
                  </section>
                  <section>
                    <h5>Body</h5>
                    <textarea value={repeater.body} onChange={(event) => setRepeater((current) => ({ ...current, body: event.target.value }))} />
                  </section>
                </div>
                {replay && (
                  <div className="proxy-replay-result">
                    <h5>Response · HTTP {replay.status} · {replay.duration_ms}ms</h5>
                    <VaultMarkedPre text={`${proxyHeadersToText(replay.headers)}\n\n${replay.body || ""}`} />
                  </div>
                )}
              </section>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

function ProxyPanel({ review, onOpenDevice = null }) {
  const [flows, setFlows] = useState([]);
  const [selected, setSelected] = useState(null);
  const [filter, setFilter] = useState("");
  const [includeNoise, setIncludeNoise] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [runnerUnavailable, setRunnerUnavailable] = useState(false);
  const [composerOpen, setComposerOpen] = useState(false);
  const [repeater, setRepeater] = useState({ method: "GET", url: "", headers: "", body: "" });
  const [replay, setReplay] = useState(null);
  const [sending, setSending] = useState(false);
  const [startingDevice, setStartingDevice] = useState(false);
  const [device, setDevice] = useState(null);
  const [captureBusy, setCaptureBusy] = useState(false);

  async function beginDevice() {
    setStartingDevice(true);
    setError("");
    try {
      await startAndroidDevice(review.id);
      if (onOpenDevice) onOpenDevice();
      await load();
    } catch (deviceError) {
      setError(deviceError.message || "Could not start the Android device.");
    } finally {
      setStartingDevice(false);
    }
  }

  async function load() {
    setLoading(true);
    try {
      const [result, status] = await Promise.all([
        getAndroidProxyFlows(review.id, { limit: 300, includeNoise }),
        getAndroidDeviceStatus(review.id).catch(() => null),
      ]);
      setFlows(Array.isArray(result.flows) ? result.flows : []);
      setDevice(status);
      setError("");
      setRunnerUnavailable(false);
    } catch (loadError) {
      const message = String(loadError.message || "");
      setFlows([]);
      setRunnerUnavailable(/not configured|not reachable|not running|no dedicated/i.test(message));
      setError(message || "Could not read captured requests.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [review.id, includeNoise]);

  async function startCapture() {
    setCaptureBusy(true);
    setError("");
    try {
      await setAndroidDeviceProxy(review.id, "start");
      await installAndroidDeviceCa(review.id).catch(() => null);
      await load();
    } catch (captureError) {
      setError(captureError.message || "Could not start proxy capture.");
    } finally {
      setCaptureBusy(false);
    }
  }

  async function stopCapture() {
    setCaptureBusy(true);
    setError("");
    try {
      await setAndroidDeviceProxy(review.id, "stop");
      await load();
    } catch (captureError) {
      setError(captureError.message || "Could not stop proxy capture.");
    } finally {
      setCaptureBusy(false);
    }
  }

  function choose(flow) {
    setSelected(flow);
    setReplay(null);
    setComposerOpen(true);
    setRepeater({
      method: flow.method || "GET",
      url: flow.url || "",
      headers: proxyHeadersToText(flow.request_headers),
      body: flow.request_body || "",
    });
  }

  function composeNew() {
    setSelected(null);
    setReplay(null);
    setComposerOpen(true);
    setRepeater({ method: "GET", url: "", headers: "", body: "" });
  }

  async function send() {
    setSending(true);
    setError("");
    try {
      const result = await replayAndroidProxy(review.id, {
        method: repeater.method,
        url: repeater.url,
        headers: proxyTextToHeaders(repeater.headers),
        body: repeater.body,
      });
      setReplay(result);
    } catch (sendError) {
      setError(sendError.message || "Request failed.");
    } finally {
      setSending(false);
    }
  }

  const needle = filter.trim().toLowerCase();
  const visible = needle
    ? flows.filter((flow) => `${flow.method} ${flow.url} ${flow.status}`.toLowerCase().includes(needle))
    : flows;
  const proxyObservations = (review.android_scan?.modules || [])
    .flatMap((module) => module.observations || [])
    .filter((item) => item.type === "proxy" || (item.type === "proxy.request" && Array.isArray(item.mutations) && item.mutations.length))
    .slice(0, 40);

  return (
    <div className="proxy-panel">
      <div className="proxy-head">
        <div>
          <div className="eyebrow">Proxy</div>
          <h2>Captured requests</h2>
          <p className="note">Start the device, turn proxying on, install the CA, then use the app. Requests and responses appear here as you interact.</p>
        </div>
        <div className="proxy-head-actions">
          <span className={`health-pill ${device?.mitm_running ? "is-up" : ""}`}>
            {device?.mitm_running ? `capturing · ${device?.mitm?.capture_count || flows.length}` : "proxy off"}
          </span>
          {device?.mitm_running ? (
            <button type="button" className="secondary compact" disabled={captureBusy} onClick={stopCapture}>{captureBusy ? "Stopping…" : "Stop capture"}</button>
          ) : (
            <button type="button" className="secondary compact" disabled={captureBusy} onClick={startCapture}>{captureBusy ? "Starting…" : "Start capture"}</button>
          )}
          <label className="proxy-noise">
            <input type="checkbox" checked={includeNoise} onChange={(event) => setIncludeNoise(event.target.checked)} />
            Show system noise
          </label>
          <button type="button" className="ghost compact" onClick={load} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </button>
          <button type="button" className="secondary compact" onClick={composeNew}>New request</button>
        </div>
      </div>

      {runnerUnavailable ? (
        <div className="proxy-runner-state">
          <h3>Android runner is not running</h3>
          <p className="note">Start the review device first. The proxy list fills once the runner is up and you enable proxying.</p>
          <div className="proxy-runner-actions">
            <button type="button" className="secondary compact" onClick={beginDevice} disabled={startingDevice}>
              {startingDevice ? "Starting device…" : "Start device"}
            </button>
            <span className="note">Then enable proxying and install the CA in the device tools.</span>
          </div>
        </div>
      ) : (
        <div className="proxy-layout">
          <aside className="proxy-sidebar">
            <input
              className="proxy-filter"
              placeholder="Filter host, path, or status"
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
            />
            <div className="proxy-sidebar-meta">
              <span>{visible.length} request{visible.length === 1 ? "" : "s"}</span>
              {flows.length !== visible.length && <span>{flows.length} total</span>}
            </div>
            <div className="proxy-rows">
              {visible.length === 0 && (
                <div className="proxy-empty-list">
                  <strong>No captured requests</strong>
                  <span>Turn Proxying on in the device tools, install the CA, then interact with the app.</span>
                </div>
              )}
              {visible.map((flow) => (
                <button
                  type="button"
                  key={flow.id}
                  className={`proxy-row${selected?.id === flow.id ? " is-selected" : ""}`}
                  onClick={() => choose(flow)}
                >
                  <span className={`proxy-method method-${String(flow.method || "").toLowerCase()}`}>{flow.method || "?"}</span>
                  <span className="proxy-url">{String(flow.url || "").replace(/^https?:\/\//, "")}</span>
                  <span className={`proxy-status status-${String(flow.status || "").charAt(0)}`}>{flow.status || "—"}</span>
                </button>
              ))}
            </div>
          </aside>

          <main className="proxy-main">
            {error && !runnerUnavailable && <p className="form-error">{error}</p>}

            {selected && (
              <section className="proxy-card">
                <div className="proxy-card-head">
                  <h3>{selected.method} {selected.url}</h3>
                  <span className="note">{selected.response_size ? `${selected.response_size} B response` : ""}</span>
                </div>
                <div className="proxy-pair">
                  <div>
                    <h5>Request</h5>
                    <VaultMarkedPre className="triage-excerpt" text={`${selected.method} ${selected.url}\n${proxyHeadersToText(selected.request_headers)}\n\n${selected.request_body || ""}`} />
                  </div>
                  <div>
                    <h5>Response {selected.status ? `· ${selected.status}` : ""}</h5>
                    <VaultMarkedPre className="triage-excerpt" text={`HTTP ${selected.status || "—"}\n${proxyHeadersToText(selected.response_headers)}\n\n${selected.response_body || ""}`} />
                  </div>
                </div>
              </section>
            )}

            {!selected && !composerOpen && (
              <div className="proxy-placeholder">
                <h3>Select a request</h3>
                <p>Pick a captured call to inspect the full request and response, or compose a new one.</p>
                <button type="button" className="secondary compact" onClick={composeNew}>Compose request</button>
              </div>
            )}

            {composerOpen && (
              <section className="proxy-card proxy-composer">
                <div className="proxy-card-head">
                  <h3>Request composer</h3>
                  <button type="button" className="ghost compact" onClick={() => setComposerOpen(false)}>Close</button>
                </div>
                <div className="proxy-composer-line">
                  <select value={repeater.method} onChange={(event) => setRepeater({ ...repeater, method: event.target.value })}>
                    {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"].map((method) => <option key={method} value={method}>{method}</option>)}
                  </select>
                  <input value={repeater.url} onChange={(event) => setRepeater({ ...repeater, url: event.target.value })} placeholder="https://target/api" />
                  <button type="button" onClick={send} disabled={sending || !repeater.url}>{sending ? "Sending…" : "Send"}</button>
                </div>
                <div className="proxy-pair proxy-composer-fields">
                  <div>
                    <h5>Headers</h5>
                    <textarea value={repeater.headers} onChange={(event) => setRepeater({ ...repeater, headers: event.target.value })} spellCheck={false} />
                    <h5>Body</h5>
                    <textarea value={repeater.body} onChange={(event) => setRepeater({ ...repeater, body: event.target.value })} spellCheck={false} />
                  </div>
                  <div>
                    <h5>Response {replay?.status ? `· ${replay.status}` : ""}</h5>
                    <VaultMarkedPre className="triage-excerpt proxy-response" text={replay ? `${replay.status} ${replay.status_text || ""}\n${proxyHeadersToText(replay.headers)}\n\n${replay.body || ""}` : "Send the request to see the response."} />
                  </div>
                </div>
              </section>
            )}
          </main>
        </div>
      )}

      {proxyObservations.length > 0 && (
        <details className="dynamic-detail proxy-payloads">
          <summary>Payloads tested in the last Android scan</summary>
          {proxyObservations.map((item, index) => item.type === "proxy" ? (
            <div className="proxy-request" key={`tested-${index}`}>
              <strong>{item.field || "proxy mutation"}</strong>
              <span className="note">Payload: <code>{item.payload}</code> · signal {item.kind || "—"} · status {item.status || "—"}</span>
              {item.reason && <span className="note">{item.reason}</span>}
            </div>
          ) : (
            <div className="proxy-request" key={`tested-${index}`}>
              <strong>{item.method} {item.url}</strong>
              {item.mutations.slice(0, 12).map((mutation, mutationIndex) => (
                <span className="note" key={mutationIndex}>{mutation.location}:{mutation.name} = <code>{mutation.payload}</code> · status {mutation.status || "—"}{mutation.signal ? ` · ${mutation.signal}` : ""}</span>
              ))}
              {item.mutations.length > 12 && <span className="note">{item.mutations.length - 12} more mutation(s).</span>}
            </div>
          ))}
        </details>
      )}
    </div>
  );
}

function AttackPathsPanel({ review, onOpenDevice = null }) {
  const isAndroidTarget = Boolean(review.partial?.apk)
    || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""))
    || review.stack === "Android (APK)";
  const canOpenDevice = Boolean(onOpenDevice) && isAndroidTarget;
  const [data, setData] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState(null);
  const [run, setRun] = useState(null);
  const [runPathId, setRunPathId] = useState(null);
  const [runBusy, setRunBusy] = useState(false);
  const [allowStateChanging, setAllowStateChanging] = useState(() => {
    try {
      return localStorage.getItem(`helioscan.attackPaths.allowStateChanging:${review.id}`) !== "false";
    } catch {
      return true;
    }
  });
  const [manualEvidence, setManualEvidence] = useState("");
  const [manualBusy, setManualBusy] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem(
        `helioscan.attackPaths.allowStateChanging:${review.id}`,
        allowStateChanging ? "true" : "false",
      );
    } catch {
      // Storage may be unavailable; the in-session choice still applies.
    }
  }, [review.id, allowStateChanging]);

  useEffect(() => {
    const warning = data?.warning || review.attack_paths_warning;
    if (!warning) return;
    pushNotification({
      level: "warn",
      title: "AI planning warning",
      message: warning,
      key: `attack-paths-warning:${review.id}:${warning}`,
    });
  }, [review.id, data?.warning, review.attack_paths_warning]);

  useEffect(() => {
    if (!error) return;
    pushNotification({
      level: "error",
      title: "Attack paths",
      message: error,
      key: `attack-paths-error:${review.id}:${error}`,
    });
  }, [review.id, error]);

  useEffect(() => {
    let active = true;
    getAttackPaths(review.id)
      .then((next) => {
        if (!active) return;
        setData(next);
        setError("");
        if (Array.isArray(next.active_runs) && next.active_runs.length && !runPathId) {
          const activeRun = next.active_runs[0];
          setRunPathId(activeRun.path_id);
          setExpanded(activeRun.path_id);
          getAttackPathRun(review.id, activeRun.path_id)
            .then((result) => { if (active) setRun(result.run); })
            .catch(() => {});
        }
      })
      .catch((loadError) => {
        if (active) setError(loadError.message || "Could not load attack paths.");
      });
    return () => { active = false; };
  }, [review.id, review.attack_paths_generated_at]);

  useEffect(() => {
    if (!runPathId || !["running", "paused"].includes(run?.status)) return undefined;
    const timer = setInterval(async () => {
      try {
        const next = await getAttackPathRun(review.id, runPathId);
        setRun(next.run);
        if (!["running", "paused"].includes(next.run?.status)) {
          clearInterval(timer);
          getAttackPaths(review.id).then(setData).catch(() => {});
        }
      } catch {
        // Keep the last known run state.
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [review.id, runPathId, run?.status]);

  useEffect(() => {
    if (!run?.pending_manual) return;
    if (canOpenDevice) onOpenDevice();
  }, [run?.pending_manual?.index, run?.pending_manual?.requested_at, canOpenDevice]);

  useEffect(() => {
    if (runPathId) return undefined;
    const timer = setInterval(() => {
      getAttackPaths(review.id)
        .then((next) => {
          setData(next);
          if (!Array.isArray(next.active_runs) || !next.active_runs.length) return;
          const activeRun = next.active_runs[0];
          setRunPathId(activeRun.path_id);
          setExpanded(activeRun.path_id);
          getAttackPathRun(review.id, activeRun.path_id)
            .then((result) => setRun(result.run))
            .catch(() => {});
        })
        .catch(() => {});
    }, 5000);
    return () => clearInterval(timer);
  }, [review.id, runPathId]);

  async function generate() {
    setBusy(true);
    setError("");
    try {
      const next = await generateAttackPaths(review.id);
      setData(next);
      setExpanded(null);
      setRun(null);
      setRunPathId(null);
    } catch (genError) {
      setError(genError.message || "Could not generate attack paths.");
    } finally {
      setBusy(false);
    }
  }

  function pathNeedsDevice(path) {
    return (path?.steps || []).some((step) => (
      ["adb", "frida", "provider", "deeplink", "browser", "manual"].includes(step.kind)
    ));
  }

  function prescribedDeviceMode() {
    const dynamic = ["queued", "running"].includes(review.dynamic?.status) ? review.dynamic?.device_mode : null;
    return dynamic || review.android_scan?.device_mode || null;
  }

  function openDeviceForPath(path) {
    if (!pathNeedsDevice(path)) return;
    if (onOpenDevice) onOpenDevice();
    startAndroidDevice(review.id, {
      device_mode: prescribedDeviceMode() || undefined,
      api_level: review.android_scan?.api_level || undefined,
    }).catch(() => {});
  }

  async function startRun(path) {
    setRunBusy(true);
    setError("");
    try {
      openDeviceForPath(path);
      const next = await runAttackPath(review.id, path.id, allowStateChanging, prescribedDeviceMode());
      setRun(next.run);
      setRunPathId(path.id);
      setExpanded(path.id);
    } catch (runError) {
      setError(runError.message || "Could not start the attack path.");
    } finally {
      setRunBusy(false);
    }
  }

  async function controlRun(action) {
    if (!runPathId) return;
    setRunBusy(true);
    setError("");
    try {
      const next = action === "pause"
        ? await pauseAttackPath(review.id, runPathId)
        : action === "resume"
          ? await resumeAttackPath(review.id, runPathId)
          : action === "restart"
            ? await restartAttackPath(review.id, runPathId, allowStateChanging)
            : await stopAttackPath(review.id, runPathId);
      setRun(next.run);
      if (action === "restart" || action === "resume") {
        const path = paths.find((item) => item.id === runPathId);
        if (path) openDeviceForPath(path);
      }
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} the attack path.`);
    } finally {
      setRunBusy(false);
    }
  }

  async function stopRun() {
    return controlRun("stop");
  }

  async function completeManual(status) {
    if (!runPathId) return;
    setManualBusy(true);
    setError("");
    try {
      const next = await completeAttackPathManual(review.id, runPathId, status, manualEvidence);
      setRun(next.run);
      setManualEvidence("");
    } catch (manualError) {
      setError(manualError.message || "Could not complete the manual step.");
    } finally {
      setManualBusy(false);
    }
  }

  async function runManualCommand(command) {
    setManualBusy(true);
    setError("");
    try {
      const result = await runAndroidDeviceExec(review.id, command);
      const output = `${result?.stdout || ""}\n${result?.stderr || ""}`.trim();
      setManualEvidence((current) => `${current ? `${current}\n\n` : ""}$ ${command}\n${output}`.trim());
    } catch (commandError) {
      setError(commandError.message || "Could not run the suggested command.");
    } finally {
      setManualBusy(false);
    }
  }

  async function runManualSetup() {
    const commands = (run?.pending_manual?.guidance?.commands || [])
      .filter((command) => /^(adb|content|am|dumpsys|pm)\s+/i.test(command) && !/logcat/i.test(command));
    if (!commands.length) return;
    setManualBusy(true);
    setError("");
    try {
      let transcript = manualEvidence;
      for (const command of commands) {
        const result = await runAndroidDeviceExec(review.id, command);
        const output = `${result?.stdout || ""}\n${result?.stderr || ""}`.trim();
        transcript = `${transcript ? `${transcript}\n\n` : ""}$ ${command}\n${output}`.trim();
      }
      setManualEvidence(transcript);
    } catch (commandError) {
      setError(commandError.message || "Could not run the manual setup commands.");
    } finally {
      setManualBusy(false);
    }
  }

  async function copyManualLink() {
    const link = run?.pending_manual?.guidance?.deepLink;
    if (!link) return;
    try {
      await navigator.clipboard?.writeText(link);
    } catch {
      // Clipboard access can be blocked; the link is still visible in the panel.
    }
  }

  async function copyManualCommand(command) {
    try {
      await navigator.clipboard?.writeText(command);
    } catch {
      // The command is still visible and selectable when clipboard access is blocked.
    }
  }

  const paths = data?.paths || review.attack_paths || [];
  const severityRank = { critical: 0, high: 1, medium: 2, low: 3 };
  const confidenceRank = { high: 0, medium: 1, low: 2 };
  const orderedPaths = [...paths].sort((left, right) => (
    (severityRank[left.severity_if_successful] ?? 9) - (severityRank[right.severity_if_successful] ?? 9)
    || (confidenceRank[left.confidence] ?? 9) - (confidenceRank[right.confidence] ?? 9)
    || String(left.id).localeCompare(String(right.id))
  ));
  const graph = data?.graph || review.attack_paths_graph || null;
  const warning = data?.warning || review.attack_paths_warning || null;
  const model = data?.model || review.attack_paths_model || null;
  const factCount = Number(graph?.summary?.nodes || graph?.nodes || 0);
  const generatedAt = data?.generated_at || review.attack_paths_generated_at || null;
  const activePath = paths.find((item) => item.id === runPathId) || null;
  const activeRunLive = runPathId ? run : null;
  const runProgress = activeRunLive?.progress || null;
  const progressPct = runProgress?.total ? Math.round((runProgress.completed / runProgress.total) * 100) : 0;
  const currentStep = Number.isInteger(activeRunLive?.current_step) ? activeRunLive.steps?.[activeRunLive.current_step] : null;

  return (
    <div className="panel attack-paths-panel">
      <div className="preview-head">
        <div>
          <h3>Attack paths</h3>
          <span title={[model, generatedAt ? new Date(generatedAt).toLocaleString() : ""].filter(Boolean).join(" · ")}>
            {orderedPaths.length} path{orderedPaths.length === 1 ? "" : "s"}
            {factCount ? ` · ${factCount} facts` : ""}
          </span>
        </div>
        <div className="attack-path-header-actions">
          {canOpenDevice && (
            <button type="button" className="secondary compact" onClick={onOpenDevice}>
              Open device
            </button>
          )}
          <label className="attack-path-approval">
            <input
              type="checkbox"
              checked={allowStateChanging}
              onChange={(event) => setAllowStateChanging(event.target.checked)}
            />
            <span>Allow state-changing steps</span>
          </label>
          <button type="button" className="primary compact" disabled={busy} onClick={generate}>
            {busy ? "Planning…" : paths.length ? "Regenerate" : "Generate paths"}
          </button>
        </div>
      </div>

      {activeRunLive && ["running", "paused"].includes(activeRunLive.status) && (
        <div className={`attack-path-progress ${activeRunLive.status}`}>
          <div className="attack-path-progress-head">
            <div>
              <strong>{activeRunLive.status === "paused" ? "Run paused" : "Run in progress"}</strong>
              <span>{activePath?.title || runPathId}</span>
            </div>
            <span>{runProgress?.completed || 0}/{runProgress?.total || 0} steps</span>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${progressPct}%` }} />
          </div>
          <div className="attack-path-progress-meta">
            {currentStep
              ? `Step ${activeRunLive.current_step + 1} of ${runProgress?.total || 0}: ${currentStep.kind} ${currentStep.target || ""} · ${currentStep.status || "queued"}`
              : activeRunLive.phase === "preparing"
                ? "Preparing the Android emulator and package…"
                : "Waiting for the first step…"}
          </div>
          <div className="attack-path-progress-actions">
            {activeRunLive.status === "running" ? (
              <button type="button" className="secondary compact" disabled={runBusy} onClick={() => controlRun("pause")}>Pause</button>
            ) : (
              <button type="button" className="primary compact" disabled={runBusy} onClick={() => controlRun("resume")}>Resume</button>
            )}
            <button type="button" className="secondary compact" disabled={runBusy} onClick={() => controlRun("stop")}>Stop</button>
            <button type="button" className="secondary compact" disabled={runBusy} onClick={() => controlRun("restart")}>Restart</button>
            {canOpenDevice && (
              <button type="button" className="secondary compact" onClick={onOpenDevice}>Open device</button>
            )}
          </div>
        </div>
      )}

      {!paths.length && !busy && (
        <div className="attack-paths-empty">
          <strong>No attack paths yet.</strong>
          <p className="note">
            Generate paths from the facts in this review. The planner chains findings, exported components,
            endpoints, credentials, and runtime observations into proposed steps.
          </p>
        </div>
      )}

      <div className="attack-path-grid">
      {orderedPaths.map((path, index) => {
        const previousPath = orderedPaths[index - 1];
        const showGroup = !previousPath || previousPath.severity_if_successful !== path.severity_if_successful;
        const open = expanded === path.id;
        const activeRun = runPathId === path.id ? run : null;
        const displaySteps = activeRun?.steps || path.last_run?.steps || path.steps || [];
        const displayLogs = activeRun?.logs || path.last_run?.logs || [];
        const pathStatus = activeRun?.status || path.last_run?.status || path.status;
        const stateChanging = displaySteps.some((step) => step.safety !== "read_only");
        return (
          <React.Fragment key={path.id}>
            {showGroup && (
              <div className="attack-path-group-head">
                <span className={`mini-severity ${path.severity_if_successful}`}>{path.severity_if_successful}</span>
                <span>
                  {orderedPaths.filter((item) => item.severity_if_successful === path.severity_if_successful).length} path
                  {orderedPaths.filter((item) => item.severity_if_successful === path.severity_if_successful).length === 1 ? "" : "s"}
                </span>
              </div>
            )}
          <article className={`attack-path-card${open ? " open" : ""}`}>
            <button
              type="button"
              className="attack-path-head"
              onClick={() => setExpanded(open ? null : path.id)}
            >
              <div>
                <div className="attack-path-badges">
                  <span className={`mini-severity ${path.severity_if_successful}`}>{path.severity_if_successful}</span>
                  <span className="badge">{path.confidence} confidence</span>
                  {path.origin && <span className="badge">{path.origin}</span>}
                  {path.helper_path && <span className="badge">helper APK · separate UID</span>}
                  {path.parent_path_id && <span className="badge">from {path.parent_path_id}</span>}
                  {pathStatus && pathStatus !== "proposed" && <span className="badge">{pathStatus}</span>}
                  {stateChanging && <span className="badge warn">state-changing</span>}
                </div>
                <strong>{path.title}</strong>
                <small>{path.goal}</small>
              </div>
              <span className="attack-path-count">
                {displaySteps.length} step{displaySteps.length === 1 ? "" : "s"}
              </span>
            </button>
            {open && (
              <div className="attack-path-body">
                <div className="attack-path-actions">
                  {(!activeRun || !["running", "paused"].includes(activeRun.status)) && (
                    <button
                      type="button"
                      className="primary compact"
                      disabled={runBusy}
                      onClick={() => startRun(path)}
                    >
                      Run path
                    </button>
                  )}
                  {activeRun?.status === "running" && (
                    <button type="button" className="secondary compact" disabled={runBusy} onClick={() => controlRun("pause")}>
                      Pause
                    </button>
                  )}
                  {activeRun?.status === "paused" && (
                    <button type="button" className="primary compact" disabled={runBusy} onClick={() => controlRun("resume")}>
                      Resume
                    </button>
                  )}
                  {activeRun && ["running", "paused"].includes(activeRun.status) && (
                    <>
                      <button type="button" className="secondary compact" disabled={runBusy} onClick={() => controlRun("stop")}>
                        Stop
                      </button>
                      <button type="button" className="secondary compact" disabled={runBusy} onClick={() => controlRun("restart")}>
                        Restart
                      </button>
                    </>
                  )}
                  {onOpenDevice && (
                    <button type="button" className="secondary compact" onClick={onOpenDevice}>
                      Open device
                    </button>
                  )}
                </div>
                {activeRun?.pending_manual && (
                  <div className="attack-path-manual">
                    <div className="attack-path-manual-head">
                      <strong>Manual action required</strong>
                      <span>Step {(Number(activeRun.pending_manual.index) || 0) + 1}</span>
                    </div>
                    <p>
                      {activeRun.pending_manual.step?.action
                        || activeRun.pending_manual.step?.target
                        || "Complete the action on the target, then record what happened."}
                    </p>
                    {activeRun.pending_manual.step?.expected_evidence && (
                      <small>Expected evidence: {activeRun.pending_manual.step.expected_evidence}</small>
                    )}
                    {activeRun.pending_manual.step?.stop_condition && (
                      <small>Stop if: {activeRun.pending_manual.step.stop_condition}</small>
                    )}
                    <small>
                      The emulator opens automatically for Android paths. Use Open device to watch the screen,
                      run the suggested command, then record exactly what you observed.
                    </small>
                    {activeRun.pending_manual.guidance?.commands?.length > 0 && (
                      <details className="attack-path-manual-guidance" open>
                        <summary>Suggested commands</summary>
                        <div className="attack-path-manual-commands">
                          {activeRun.pending_manual.guidance.commands.map((command) => {
                            const deviceCommand = /^(adb|content|am|dumpsys|pm)\s+/i.test(command);
                            return (
                              <div className="attack-path-manual-command" key={command}>
                                <code>{command}</code>
                                {deviceCommand ? (
                                  <button
                                    type="button"
                                    className="secondary compact"
                                    disabled={manualBusy}
                                    onClick={() => runManualCommand(command)}
                                  >
                                    Run
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    className="secondary compact"
                                    onClick={() => copyManualCommand(command)}
                                  >
                                    Copy
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      </details>
                    )}
                    {(activeRun.pending_manual.guidance?.tips || []).map((tip) => (
                      <small key={tip}>{tip}</small>
                    ))}
                    <div className="attack-path-manual-actions">
                      {onOpenDevice && (
                        <button type="button" className="secondary compact" onClick={onOpenDevice}>Open device</button>
                      )}
                      {activeRun.pending_manual.guidance?.commands?.length > 0 && (
                        <button type="button" className="primary compact" disabled={manualBusy} onClick={runManualSetup}>
                          Run setup
                        </button>
                      )}
                      {activeRun.pending_manual.guidance?.deepLink && (
                        <button type="button" className="secondary compact" onClick={copyManualLink}>
                          Copy link
                        </button>
                      )}
                    </div>
                    {activeRun.pending_manual.guidance?.deepLink && (
                      <div className="attack-path-manual-link">
                        <span>Deep link</span>
                        <code>{activeRun.pending_manual.guidance.deepLink}</code>
                      </div>
                    )}
                    <textarea
                      rows={3}
                      value={manualEvidence}
                      onChange={(event) => setManualEvidence(event.target.value)}
                      placeholder="Paste the output, screenshot note, or observation that proves the step."
                    />
                    <div className="attack-path-manual-actions">
                      <button
                        type="button"
                        className="primary compact"
                        disabled={manualBusy}
                        onClick={() => completeManual("completed")}
                      >
                        {manualBusy ? "Saving…" : "Mark complete"}
                      </button>
                      <button
                        type="button"
                        className="secondary compact"
                        disabled={manualBusy}
                        onClick={() => completeManual("skipped")}
                      >
                        Skip step
                      </button>
                      <button
                        type="button"
                        className="secondary compact"
                        disabled={manualBusy}
                        onClick={() => completeManual("failed")}
                      >
                        Mark failed
                      </button>
                    </div>
                  </div>
                )}
                {path.impact && <p className="note"><strong>Impact if successful:</strong> {path.impact}</p>}
                {(activeRun?.summary || path.last_run?.summary) && (
                  <p className="note"><strong>Result:</strong> {activeRun?.summary || path.last_run.summary}</p>
                )}
                {path.why_this_path && <p className="note">{path.why_this_path}</p>}
                {(path.parent_path_id || path.last_run?.harvest) && (
                  <p className="note">
                    {[
                      path.parent_path_id ? `via ${path.parent_path_id}` : "",
                      Array.isArray(path.derived_from_steps) && path.derived_from_steps.length ? `steps ${path.derived_from_steps.join(", ")}` : "",
                      path.last_run?.harvest?.credential_captured ? "credential captured" : "",
                      path.last_run?.harvest?.object_ids?.length ? `ids ${path.last_run.harvest.object_ids.slice(0, 4).join(", ")}` : "",
                      path.last_run?.harvest?.urls?.length ? path.last_run.harvest.urls[0] : "",
                    ].filter(Boolean).join(" · ")}
                  </p>
                )}
                {Array.isArray(path.preconditions) && path.preconditions.length > 0 && (
                  <>
                    <h4>Preconditions</h4>
                    <ul className="attack-path-list">
                      {path.preconditions.map((item, index) => <li key={index}>{item}</li>)}
                    </ul>
                  </>
                )}
                <Suspense fallback={<p className="note">Loading path map…</p>}>
                  <AttackPathGraph path={path} steps={displaySteps} status={pathStatus} />
                </Suspense>
                <details className="attack-path-step-details" open={false}>
                  <summary>Step details ({displaySteps.length})</summary>
                  <ol className="attack-path-steps">
                  {displaySteps.map((step, index) => (
                    <li key={index}>
                      <div className="attack-path-step-head">
                        <span className="badge">{step.kind}</span>
                        <span className={`badge${step.safety === "read_only" ? "" : " warn"}`}>
                          {String(step.safety || "state_changing").replace(/_/g, " ")}
                        </span>
                        {step.status && <span className="badge">{step.status}</span>}
                        <code>{step.target || "—"}</code>
                        <CopyTextButton resolveText={() => attackStepCopyText(step, revealVaultEntry, () => getVault({ reviewId: review.id }))} label="Copy command" />
                      </div>
                      <p>{step.action}</p>
                      {Array.isArray(step.helper_steps) && step.helper_steps.length > 0 && (
                        <div className="note">
                          <strong>Helper mission ({step.helper_steps.length} step{step.helper_steps.length === 1 ? "" : "s"} under one attacker UID):</strong>
                          <ol>
                            {step.helper_steps.map((item, helperIndex) => (
                              <li key={helperIndex}>
                                <code>{item.operation}</code>
                                {" "}
                                {item.target_component || item.target_package || "target package"}
                                {item.action ? ` · ${item.action}` : ""}
                                {item.data ? ` · ${item.data}` : ""}
                              </li>
                            ))}
                          </ol>
                        </div>
                      )}
                      {step.consumes && <small>Uses: {step.consumes}</small>}
                      {step.produces && <small>Produces: {step.produces}</small>}
                      {step.expected_evidence && <small>Evidence: {step.expected_evidence}</small>}
                      {step.stop_condition && <small>Stop: {step.stop_condition}</small>}
                      {step.reason && <small>Result: {step.reason}</small>}
                      {step.error && <small>Error: {step.error}</small>}
                      {step.excerpt && <VaultMarkedPre className="attack-path-excerpt" text={step.excerpt} />}
                    </li>
                  ))}
                  </ol>
                </details>
                {path.success_criteria && (
                  <p className="note"><strong>Pass condition:</strong> {path.success_criteria}</p>
                )}
                {Array.isArray(path.required_facts) && path.required_facts.length > 0 && (
                  <>
                    <h4>Required facts</h4>
                    <div className="attack-path-facts">
                      {path.required_facts.map((fact) => <code key={fact}>{fact}</code>)}
                    </div>
                  </>
                )}
                {(activeRun || displayLogs.length > 0) && (
                  <div className="attack-path-run">
                    <div className="attack-path-run-head">
                      <strong>Run terminal</strong>
                      <span>{activeRun?.status || path.last_run?.status || "completed"} · {displayLogs.length} lines</span>
                    </div>
                    <div className="attack-path-terminal">
                      {displayLogs.map((line, index) => (
                        <div className={`attack-path-log ${line.level || "info"}`} key={index}>
                          <span>{line.ts ? new Date(line.ts).toLocaleTimeString() : ""}</span>
                          <strong>{line.level || "info"}</strong>
                          <em><VaultMarked text={line.message} /></em>
                        </div>
                      ))}
                      {!displayLogs.length && <div className="attack-path-log">Waiting for output…</div>}
                    </div>
                  </div>
                )}
              </div>
            )}
          </article>
          </React.Fragment>
        );
      })}
      </div>
    </div>
  );
}

function ProjectDetailsPanel({ review, onSave, onSaveProject, onNotify }) {
  const [form, setForm] = useState({
    app_name: review.app_name || review.project || "",
    client: review.client || "",
    start_date: review.start_date || "",
    due_date: review.due_date || "",
    engagement_notes: review.engagement_notes || review.project_engagement_notes || "",
    scan_speed: review.scan_speed || "fast",
    ai_provider: review.ai_provider || review.project_ai_provider || "",
    ai_model: review.ai_model || review.project_ai_model || "",
    allow_data_mutations: Boolean(review.project_allow_data_mutations),
    allow_ai_credentials_and_secrets: Boolean(review.project_allow_ai_credentials_and_secrets),
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [aiSettings, setAiSettings] = useState({});
  const [effectiveModel, setEffectiveModel] = useState("");
  const [effectiveProvider, setEffectiveProvider] = useState("");
  const speedEditable = true;
  const selectedSpeed = scanSpeedOption(form.scan_speed);

  useEffect(() => {
    setForm({
      app_name: review.app_name || review.project || "",
      client: review.client || "",
      start_date: review.start_date || "",
      due_date: review.due_date || "",
      engagement_notes: review.engagement_notes || review.project_engagement_notes || "",
      scan_speed: review.scan_speed || "fast",
      ai_provider: review.ai_provider || review.project_ai_provider || "",
      ai_model: review.ai_model || review.project_ai_model || "",
      allow_data_mutations: Boolean(review.project_allow_data_mutations),
      allow_ai_credentials_and_secrets: Boolean(review.project_allow_ai_credentials_and_secrets),
    });
  // Initialize the form when the review changes. Metadata refreshes must not
  // overwrite a project default the user is editing.
  }, [review.id]);

  useEffect(() => {
    let active = true;
    getSettings()
      .then((settings) => {
        if (!active) return;
        setAiSettings(settings || {});
        const provider = settings.platform_default_provider || settings.llm_provider || settings.env_llm_provider || "opencode";
        setEffectiveProvider(provider);
        setEffectiveModel(
          settings.platform_default_model
          || (provider === "opencode" ? settings.effective_model : settings.llm_model)
          || "",
        );
      })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  const providers = ["opencode", "xai", "openai", "ollama"];
  // When the project inherits, use the platform-default provider so a model
  // from another provider cannot be pinned under this project.
  const modelProvider = form.ai_provider || effectiveProvider;
  const visibleModels = modelsForProvider(aiSettings, modelProvider);
  useEffect(() => {
    if (!modelProvider || modelProvider === "none") return;
    const allowed = modelsForProvider(aiSettings, modelProvider);
    if (!allowed.length) return;
    setForm((current) => (current.ai_model && !allowed.some((model) => model.id === current.ai_model)
      ? { ...current, ai_model: "" }
      : current));
  }, [modelProvider, form.ai_model, aiSettings]);

  async function save() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const patch = {
        app_name: form.app_name,
        client: form.client,
        start_date: form.start_date,
        due_date: form.due_date,
        engagement_notes: form.engagement_notes,
        ai_provider: form.ai_provider,
        ai_model: form.ai_model,
      };
      if (speedEditable) patch.scan_speed = form.scan_speed;
      await onSave(review.id, patch, { silent: true });
      if (review.project_id && onSaveProject) {
        await onSaveProject(review.project_id, {
          name: form.app_name,
          ai_provider: form.ai_provider,
          ai_model: form.ai_model,
          allow_data_mutations: form.allow_data_mutations,
          allow_ai_credentials_and_secrets: form.allow_ai_credentials_and_secrets,
          engagement_notes: form.engagement_notes,
        }, { silent: true });
      }
      if (typeof onNotify === "function") onNotify("Project saved.");
      else setNotice("Project saved.");
    } catch (saveError) {
      setError(saveError.message || "Could not save project details.");
    } finally {
      setBusy(false);
    }
  }

  async function changeScanSpeed(value) {
    if (!speedEditable) return;
    setForm((current) => ({ ...current, scan_speed: value }));
    setBusy(true);
    setError("");
    try {
      const next = await onSave(review.id, { scan_speed: value });
      if (next?.scan_speed) {
        setForm((current) => ({ ...current, scan_speed: next.scan_speed }));
      }
      setNotice(`Scan speed set to ${scanSpeedOption(value).label}.`);
    } catch (speedError) {
      setError(speedError.message || "Could not change the scan speed.");
      setForm((current) => ({ ...current, scan_speed: review.scan_speed || "fast" }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel project-details">
      <div className="preview-head">
        <h3>Project details</h3>
      </div>
      <div className="project-details-grid">
        <label className="settings-field">
          <span>Application / project name</span>
          <input
            type="text"
            maxLength={120}
            value={form.app_name}
            disabled={busy}
            onChange={(event) => setForm({ ...form, app_name: event.target.value })}
          />
        </label>
        <label className="settings-field">
          <span>Client</span>
          <input
            type="text"
            maxLength={120}
            value={form.client}
            disabled={busy}
            placeholder="Client or business unit"
            onChange={(event) => setForm({ ...form, client: event.target.value })}
          />
        </label>
        <label className="settings-field">
          <span>Start date</span>
          <input
            type="date"
            value={form.start_date}
            disabled={busy}
            onChange={(event) => setForm({ ...form, start_date: event.target.value })}
          />
        </label>
        <label className="settings-field">
          <span>Due date</span>
          <input
            type="date"
            value={form.due_date}
            disabled={busy}
            onChange={(event) => setForm({ ...form, due_date: event.target.value })}
          />
        </label>
        <label className="settings-field">
          <span>Scan speed</span>
          <select
            value={form.scan_speed}
            disabled={busy || !speedEditable}
            onChange={(event) => changeScanSpeed(event.target.value)}
          >
            {SCAN_SPEED_OPTIONS.map((option) => (
              <option key={option.id} value={option.id}>{option.label}</option>
            ))}
          </select>
          <small className="settings-hint">
            Estimated {selectedSpeed.estimate}.
            {review.status === "running"
              ? " Applies to this review and the project default. A stage already running may finish with its current settings."
              : " Changing this updates this review and the project default."}
          </small>
        </label>
        <label className="settings-field">
          <span>AI provider</span>
          <select
            value={form.ai_provider}
            disabled={busy}
            onChange={(event) => setForm({ ...form, ai_provider: event.target.value, ai_model: "" })}
          >
            <option value="">
              Inherit platform default{effectiveProvider ? ` (${{
                opencode: "OpenCode",
                xai: "xAI Grok",
                openai: "OpenAI-compatible",
                ollama: "Ollama",
                none: "Disabled",
              }[effectiveProvider] || effectiveProvider})` : ""}
            </option>
            {providers.map((provider) => (
              <option key={provider} value={provider}>
                {provider === "opencode" ? "OpenCode" : provider === "xai" ? "xAI Grok" : provider === "openai" ? "OpenAI-compatible" : "Ollama"}
              </option>
            ))}
            <option value="none">Disabled (deterministic only)</option>
          </select>
          <small className="settings-hint">Applies to new reviews and reruns from this project.</small>
        </label>
        <label className="settings-field">
          <span>AI model</span>
          <select
            value={form.ai_model}
            disabled={busy || form.ai_provider === "none"}
            onChange={(event) => setForm({ ...form, ai_model: event.target.value })}
          >
            <option value="">
              {form.ai_provider ? "Provider default" : `Inherit platform default${effectiveModel ? ` (${effectiveModel})` : ""}`}
            </option>
            {visibleModels.map((model) => (
              <option key={model.id} value={model.id}>{model.id}</option>
            ))}
            {modelProvider === "opencode" && form.ai_model && !visibleModels.some((model) => model.id === form.ai_model) && (
              <option value={form.ai_model}>{form.ai_model}</option>
            )}
          </select>
          <small className="settings-hint">
            {form.ai_provider === "none"
              ? "AI is disabled for this project."
              : "Pin a specific provider/model for this project instead of using the platform default."}
          </small>
        </label>
        <label className="settings-wide settings-check">
          <input
            type="checkbox"
            checked={form.allow_data_mutations}
            disabled={busy || !review.project_id}
            onChange={(event) => setForm({ ...form, allow_data_mutations: event.target.checked })}
          />
          <span>
            <strong>Allow data-mutation probes by default</strong>
            <small>Android scans for this project may insert and clean up a harness marker row in exported providers without pausing for approval. Leave unchecked to require approval for each scan.</small>
          </span>
        </label>
        <label className="settings-wide settings-check">
          <input
            type="checkbox"
            checked={form.allow_ai_credentials_and_secrets}
            disabled={busy || !review.project_id}
            onChange={(event) => setForm({ ...form, allow_ai_credentials_and_secrets: event.target.checked })}
          />
          <span>
            <strong>Allow AI to use credentials and see secrets</strong>
            <small>
              AI review, enrichment, and attack-path planning receive raw secrets from this review and its stored review credentials, including Android test accounts. Leave unchecked to redact secrets and keep credential values in the Vault. When enabled, a remote AI provider receives these values; local Ollama keeps them on the local host. Applies to AI runs started after saving; rerun to apply. Disabling during a run stops further AI calls.
              {form.allow_ai_credentials_and_secrets && (
                ` The selected AI provider${form.ai_provider || effectiveProvider ? ` (${form.ai_provider || effectiveProvider})` : ""} will receive them.`
              )}
            </small>
          </span>
        </label>
        <label className="settings-field settings-wide">
          <span>Engagement notes <small>saved to this project, inherited by new reviews, and sent to the reviewer</small></span>
          <textarea
            className="context-input"
            maxLength={4000}
            value={form.engagement_notes}
            disabled={busy}
            placeholder="Scope, contacts, rules of engagement, environment notes..."
            onChange={(event) => setForm({ ...form, engagement_notes: event.target.value })}
          />
        </label>
      </div>
      <div className="context-actions">
        <span className="note">{form.engagement_notes.length}/4000</span>
        <button type="button" className="primary" disabled={busy || !form.app_name.trim()} onClick={save}>
          {busy ? "Saving..." : "Save project details"}
        </button>
      </div>
    </div>
  );
}

function ProjectSchedulePanel({ review }) {
  const [schedules, setSchedules] = useState([]);
  const [aiSettings, setAiSettings] = useState({});
  const [showForm, setShowForm] = useState(false);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [form, setForm] = useState({
    cadence: "daily",
    interval_minutes: 60,
    time_of_day: "02:00",
    days_of_week: [1, 2, 3, 4, 5],
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
    ai_provider: review.ai_provider || "",
    ai_model: review.ai_model || "",
  });
  const timezones = (() => {
    try { return Intl.supportedValuesOf("timeZone"); } catch { return ["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles", "Europe/London", "Europe/Berlin", "Asia/Tokyo", "Australia/Sydney"]; }
  })();
  const visibleModels = form.ai_provider ? modelsForProvider(aiSettings, form.ai_provider) : [];
  useEffect(() => {
    if (!form.ai_provider) return;
    const allowed = modelsForProvider(aiSettings, form.ai_provider);
    if (!allowed.length) return;
    setForm((current) => (current.ai_model && !allowed.some((model) => model.id === current.ai_model)
      ? { ...current, ai_model: "" }
      : current));
  }, [form.ai_provider, form.ai_model, aiSettings]);

  const load = async () => {
    try {
      const [scheduleData, settings] = await Promise.all([
        listSchedules(),
        getSettings().catch(() => ({})),
      ]);
      setSchedules((scheduleData.schedules || []).filter((schedule) => schedule.project_id === review.project_id));
      setAiSettings(settings || {});
      setError("");
    } catch (loadError) {
      setError(loadError.message || "Could not load schedules.");
    }
  };

  useEffect(() => {
    load();
  }, [review.project_id]);

  async function add(event) {
    event.preventDefault();
    if (!review.project_id) {
      setError("This review is not attached to a project.");
      return;
    }
    setBusy("create");
    setError("");
    setNotice("");
    try {
      await createSchedule({
        name: `${review.app_name || review.project || "Project"} schedule`,
        project_id: review.project_id,
        source_type: "project",
        cadence: form.cadence,
        interval_minutes: form.interval_minutes,
        time_of_day: form.time_of_day,
        days_of_week: form.days_of_week,
        timezone: form.timezone,
        scan_speed: review.scan_speed || "fast",
        ai_only: Boolean(review.ai_only),
        ai_provider: form.ai_provider || review.ai_provider || "",
        ai_model: form.ai_model || review.ai_model || "",
        context_note: review.context_note || "",
      });
      setShowForm(false);
      setNotice("Schedule added.");
      await load();
    } catch (addError) {
      setError(addError.message || "Could not add the schedule.");
    } finally {
      setBusy("");
    }
  }

  async function act(schedule, action) {
    setBusy(`${action}:${schedule.id}`);
    setError("");
    setNotice("");
    try {
      if (action === "run") await runScheduleNow(schedule.id);
      else if (action === "toggle") await updateSchedule(schedule.id, { enabled: !schedule.enabled });
      else if (action === "delete") {
        if (!window.confirm(`Delete schedule "${schedule.name}"?`)) return;
        await removeSchedule(schedule.id);
      }
      await load();
    } catch (actionError) {
      setError(actionError.message || `Could not ${action} the schedule.`);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="panel project-schedule">
      <div className="preview-head">
        <div>
          <h3>Schedule</h3>
          <span className="note">Queue fresh reviews from the retained source.</span>
        </div>
        <button type="button" className="secondary compact" onClick={() => setShowForm((current) => !current)}>
          {showForm ? "Cancel" : "Add schedule"}
        </button>
      </div>
      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert success">{notice}</div>}
      {schedules.length === 0 && !showForm && <p className="note">No schedule attached to this project.</p>}
      {schedules.map((schedule) => (
        <div className="schedule-card" key={schedule.id}>
          <div>
            <div className="schedule-card-head">
              <strong>{schedule.name}</strong>
              <span className={`health-pill ${schedule.enabled ? "is-up" : ""}`}>{schedule.enabled ? "enabled" : "disabled"}</span>
              <span className={`health-pill ${schedule.last_status === "error" ? "is-down" : ""}`}>{schedule.last_status || "never"}</span>
            </div>
            <p className="note">{scheduleCadenceLabel(schedule)} · {schedule.scan_speed}{schedule.ai_only ? " · AI only" : ""}{schedule.ai_model ? ` · ${schedule.ai_model}` : ""} · next {schedule.next_run_at ? new Date(schedule.next_run_at).toLocaleString() : "—"}</p>
            {schedule.last_error && <p className="error-text">{schedule.last_error}</p>}
            {schedule.last_review_id && <p className="note">Last review: <code>{schedule.last_review_id}</code></p>}
          </div>
          <div className="schedule-actions">
            <button type="button" className="secondary compact" disabled={Boolean(busy)} onClick={() => act(schedule, "run")}>{busy === `run:${schedule.id}` ? "Queueing…" : "Queue now"}</button>
            <button type="button" className="ghost compact" disabled={Boolean(busy)} onClick={() => act(schedule, "toggle")}>{schedule.enabled ? "Disable" : "Enable"}</button>
            <button type="button" className="ghost danger compact" disabled={Boolean(busy)} onClick={() => act(schedule, "delete")}>Delete</button>
          </div>
        </div>
      ))}
      {showForm && (
        <form className="schedule-form project-schedule-form" onSubmit={add}>
          <div className="schedule-section-title schedule-wide">Schedule</div>
          <label>Schedule type
            <select value={form.cadence} onChange={(event) => setForm({ ...form, cadence: event.target.value })}>
              <option value="interval">Every N minutes</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </select>
          </label>
          {form.cadence === "interval" ? (
            <label>Interval (minutes)<input type="number" min={5} max={10080} value={form.interval_minutes} onChange={(event) => setForm({ ...form, interval_minutes: Number(event.target.value) })} /></label>
          ) : (
            <label>Time of day<input type="time" value={form.time_of_day} onChange={(event) => setForm({ ...form, time_of_day: event.target.value })} /></label>
          )}
          <label>Time zone
            <input list="project-schedule-panel-timezones" value={form.timezone} onChange={(event) => setForm({ ...form, timezone: event.target.value })} />
            <datalist id="project-schedule-panel-timezones">{timezones.map((zone) => <option key={zone} value={zone} />)}</datalist>
          </label>
          {form.cadence === "weekly" && (
            <div className="schedule-wide schedule-days">
              <span>Days</span>
              {["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"].map((day, index) => (
                <label key={day} className="schedule-check">
                  <input
                    type="checkbox"
                    checked={form.days_of_week.includes(index)}
                    onChange={(event) => setForm({
                      ...form,
                      days_of_week: event.target.checked
                        ? [...new Set([...form.days_of_week, index])].sort((a, b) => a - b)
                        : form.days_of_week.filter((item) => item !== index),
                    })}
                  />
                  {day}
                </label>
              ))}
            </div>
          )}
          <label>AI provider
            <select value={form.ai_provider} onChange={(event) => setForm({ ...form, ai_provider: event.target.value, ai_model: "" })}>
              <option value="">Project default</option>
              {["opencode", "xai", "openai", "ollama"].map((provider) => <option key={provider} value={provider}>{provider}</option>)}
            </select>
          </label>
          <label>AI model
            <select value={form.ai_model} onChange={(event) => setForm({ ...form, ai_model: event.target.value })}>
              <option value="">{form.ai_provider ? "Provider default" : "Project default"}</option>
              {visibleModels.map((model) => <option key={model.id} value={model.id}>{model.name || model.id}</option>)}
            </select>
          </label>
          <button type="submit" className="secondary" disabled={busy === "create"}>{busy === "create" ? "Adding…" : "Add schedule"}</button>
        </form>
      )}
    </div>
  );
}

const ANDROID_SCAN_MODULES = [
  { id: "supply_chain", label: "Third-party SDK and supply chain", description: "Inventory bundled SDKs, trackers, frameworks, native ABIs, and signing metadata under OWASP M2.", available: true, default: true, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "login", label: "Credentialed access", description: "Use stored test credentials to sign in before runtime testing.", available: true, default: false, safety: "state_changing" },
  { id: "component_matrix", label: "Component permission matrix", description: "Inventory exported components, permissions, protection levels, authorities, and URI-grant settings.", available: true, default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "components", label: "Exported components", description: "Launch exported activities, services, receivers, and query providers.", available: true, default: true, mastg: ["MASTG-TEST-0364","MASTG-TEST-0365","MASTG-TEST-0366","MASTG-TEST-0356","MASTG-TEST-0029","MASTG-TEST-0007"], mastg_manual: ["MASTG-TEST-0024","MASTG-TEST-0026","MASTG-TEST-0030","MASTG-TEST-0355","MASTG-TEST-0357","MASTG-TEST-0381","MASTG-TEST-0002","MASTG-TEST-0025","MASTG-TEST-0034","MASTG-TEST-0036"], safety: "state_changing" },
  { id: "deep_links", label: "Deep links and App Links", description: "Probe exported BROWSABLE/deep-link activities with controlled URIs.", available: true, default: true, mastg: ["MASTG-TEST-0028","MASTG-TEST-0394"], mastg_manual: ["MASTG-TEST-0393"], safety: "state_changing" },
  { id: "injection", label: "Injection and OWASP probes", description: "Probe in-scope first-party, authentication, and functional providers, deep links, and visible input fields with baseline/differential SQLi, traversal, command, SSRF, XSS, redirect, and CRLF checks; ad/analytics SDK components are excluded.", available: true, default: false, mastg: ["MASTG-TEST-0002","MASTG-TEST-0025","MASTG-TEST-0027","MASTG-TEST-0033"], mastg_manual: [], safety: "state_changing" },
  { id: "storage", label: "Storage inspection", description: "Inspect app-private storage with run-as when debuggable, or Frida hooks otherwise.", available: true, default: true, mastg: ["MASTG-TEST-0001","MASTG-TEST-0003","MASTG-TEST-0207","MASTG-TEST-0287"], mastg_manual: ["MASTG-TEST-0200","MASTG-TEST-0201","MASTG-TEST-0202","MASTG-TEST-0203","MASTG-TEST-0231"], safety: "read_only" },
  { id: "storage_deep", label: "Deep local storage", description: "Enumerate databases, shared preferences, and app-specific external storage; read plaintext secrets and auth flags.", available: true, default: true, mastg: ["MASTG-TEST-0001","MASTG-TEST-0287","MASTG-TEST-0207","MASTG-TEST-0200"], mastg_manual: ["MASTG-TEST-0201","MASTG-TEST-0202"], safety: "read_only" },
  { id: "logging", label: "Insecure logging", description: "Hook Android and Java logging APIs and flag credentials, tokens, and PINs written to logs.", available: true, requires: "Frida", default: true, mastg: ["MASTG-TEST-0003","MASTG-TEST-0203","MASTG-TEST-0231"], mastg_manual: [], safety: "read_only" },
  { id: "pending_intents", label: "Pending intents", description: "Hook PendingIntent creation, inspect mutability flags, and report mutable intents.", available: true, requires: "Frida", default: true, mastg: ["MASTG-TEST-0030","MASTG-TEST-0381"], mastg_manual: [], safety: "read_only" },
  { id: "deserialization", label: "Deserialization sinks", description: "Hook ObjectInputStream, XMLDecoder, Gson, Jackson, and SnakeYAML to detect untrusted deserialization.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "intent_redirection", label: "Intent redirection", description: "Hook activity, service, broadcast, and PendingIntent launches for nested attacker-controlled intents.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "clipboard", label: "Clipboard leakage", description: "Hook clipboard reads and writes and flag passwords, tokens, OTPs, and session data.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "screenshot", label: "Screenshot protection", description: "Check whether sensitive activities set FLAG_SECURE to block screenshots and screen recording.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "tapjacking", label: "Tapjacking and overlays", description: "Inspect obscured-touch filtering and overlay protection on sensitive views.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "task_hijacking", label: "Task hijacking", description: "Inspect exported activities for task affinity, reparenting, and launch-mode risks used by StrandHogg-style attacks.", available: true, default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "library_load", label: "Insecure library loading", description: "Hook System.load, Runtime.load, DexClassLoader, and native dlopen for writable or external paths.", available: true, requires: "Frida", default: false, mastg: ["MASTG-TEST-0043"], mastg_manual: ["MASTG-TEST-0042"], safety: "read_only" },
  { id: "java_hooks", label: "Java method hooking", description: "Hook authentication, session, token, and shared-preference methods and record their values.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: ["MASTG-TEST-0026","MASTG-TEST-0030"], safety: "read_only" },
  { id: "method_tamper", label: "Method value tampering", description: "Return success from client-side authentication, PIN, and license checks to test bypasses.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: ["MASTG-TEST-0030"], safety: "state_changing" },
  { id: "native_hooks", label: "Native method hooking", description: "Hook dlopen, RegisterNatives, and native TLS verification entry points.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: ["MASTG-TEST-0042","MASTG-TEST-0222","MASTG-TEST-0223"], safety: "read_only" },
  { id: "auth_token", label: "Authentication tokens", description: "Capture tokens from shared preferences, account manager, HTTP headers, and cookies.", available: true, requires: "Frida", default: true, mastg: [], mastg_manual: ["MASTG-TEST-0016","MASTG-TEST-0232"], safety: "read_only" },
  { id: "play_requirements", label: "Google Play requirements", description: "Spoof Play Store installer attribution and signature checks; observe Play Integrity and licensing gates.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "api_calls", label: "API call interception", description: "Hook OkHttp, HttpURLConnection, and WebView requests; replay ID-bearing requests and probe authentication, rate limiting, mass assignment, CORS, JWT, and data exposure.", available: true, requires: "Frida", default: true, mastg: ["MASTG-TEST-0019","MASTG-TEST-0236"], mastg_manual: ["MASTG-TEST-0233","MASTG-TEST-0235"], safety: "state_changing" },
  { id: "idor", label: "IDOR replay", description: "Replay captured API requests with modified object identifiers and report confirmed object-level authorization failures.", available: true, requires: "Frida", default: false, mastg: [], mastg_manual: ["MASTG-TEST-0355"], safety: "state_changing" },
  { id: "ssl_pinning", label: "SSL/TLS pinning bypass", description: "Load Java and native unpinning hooks and record pinning/trust-manager behavior.", available: true, requires: "Frida", default: false, mastg: ["MASTG-TEST-0019","MASTG-TEST-0236","MASTG-TEST-0238"], mastg_manual: ["MASTG-TEST-0233","MASTG-TEST-0235"], safety: "read_only" },
  { id: "backup", label: "Backup exposure", description: "Run adb backup, confirm the on-device prompt, and record the files in the archive.", available: true, default: true, mastg: [], mastg_manual: ["MASTG-TEST-0009","MASTG-TEST-0216","MASTG-TEST-0262"], safety: "read_only" },
  { id: "crashes", label: "Crash and ANR sweep", description: "Run the Android monkey and inspect logcat for crashes or ANRs.", available: true, default: true, mastg: ["MASTG-TEST-0043"], mastg_manual: [], safety: "state_changing" },
  { id: "webview", label: "WebView runtime hooks", description: "Hook loadUrl, JavaScript bridges, file access, and SSL errors.", available: true, requires: "Frida", mastg: ["MASTG-TEST-0031","MASTG-TEST-0033","MASTG-TEST-0253","MASTG-TEST-0284","MASTG-TEST-0027","MASTG-TEST-0252","MASTG-TEST-0334"], mastg_manual: ["MASTG-TEST-0032","MASTG-TEST-0037","MASTG-TEST-0250","MASTG-TEST-0251"], safety: "read_only" },
  { id: "network", label: "Network and TLS interception", description: "Capture traffic through mitmproxy and test pinning/cleartext.", available: true, requires: "mitmproxy + system CA", mastg: ["MASTG-TEST-0019","MASTG-TEST-0236","MASTG-TEST-0238","MASTG-TEST-0004","MASTG-TEST-0020","MASTG-TEST-0021","MASTG-TEST-0022","MASTG-TEST-0242","MASTG-TEST-0244","MASTG-TEST-0282","MASTG-TEST-0283"], mastg_manual: ["MASTG-TEST-0233","MASTG-TEST-0235","MASTG-TEST-0023","MASTG-TEST-0295","MASTG-TEST-0217","MASTG-TEST-0218","MASTG-TEST-0234","MASTG-TEST-0285","MASTG-TEST-0286"], safety: "read_only" },
  { id: "crypto", label: "Cryptography runtime hooks", description: "Hook Cipher, MessageDigest, SecureRandom, and KeyStore.", available: true, requires: "Frida", mastg: ["MASTG-TEST-0013","MASTG-TEST-0014","MASTG-TEST-0016","MASTG-TEST-0221","MASTG-TEST-0232","MASTG-TEST-0350","MASTG-TEST-0015"], mastg_manual: ["MASTG-TEST-0204","MASTG-TEST-0212","MASTG-TEST-0205","MASTG-TEST-0208"], safety: "read_only" },
  { id: "bypass", label: "Root/emulator defense bypass", description: "Hook root, emulator, debugger, and integrity checks.", available: true, requires: "Frida", default: true, mastg: ["MASTG-TEST-0044"], mastg_manual: [], safety: "read_only" },
  { id: "native", label: "Native library analysis", description: "Inspect JNI, dynamic loading, and native hardening.", available: true, requires: "Frida", mastg: [], mastg_manual: ["MASTG-TEST-0042","MASTG-TEST-0043","MASTG-TEST-0044","MASTG-TEST-0222","MASTG-TEST-0223","MASTG-TEST-0245","MASTG-TEST-0272","MASTG-TEST-0274"], safety: "read_only" },
  { id: "telephony", label: "Telephony and device identifiers", description: "Hook IMEI, MEID, device ID, subscriber ID, SIM serial, and Android ID reads.", available: true, requires: "Frida", mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "objection", label: "Objection recon", description: "List activities, services, and keystore entries through Objection.", available: true, requires: "Objection", mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "runtime_probe", label: "Runtime framework probe", description: "Enumerate loaded Flutter, React Native, Unity, Mono, Capacitor, and Cordova runtime modules and exports.", available: true, requires: "Frida", mastg: [], mastg_manual: [], safety: "read_only" },
  { id: "mono_hooks", label: "Mono / .NET managed hooks", description: "Hook the Mono runtime and record managed method invocations, classes, and namespaces.", available: true, requires: "Frida", mastg: [], mastg_manual: [], safety: "read_only" },
];

const ANDROID_SCAN_TONES = {
  confirmed: "danger",
  not_reproduced: "success",
  inconclusive: "warn",
  skipped: "neutral",
  failed: "danger",
  queued: "info",
  running: "info",
  completed: "success",
};

function androidCommandFailed(command) {
  const exitCode = Number(command?.exit_code);
  if (Number.isFinite(exitCode) && exitCode !== 0) return true;
  const text = `${command?.stdout || ""}
${command?.stderr || ""}`;
  if (/No result found\.?/i.test(text) && !/Error while accessing provider|Exception|Permission Denial/i.test(text)) return false;
  return /(?:Error while accessing provider|SecurityException|Permission Denial|java\.lang\.|Exception:|Error:|Error type \d|Could not find provider|Unable to find package|No such file|not found|failed)/i.test(text);
}

function shellQuoteCommand(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function formatAdbCommand(argv = [], kind = "") {
  const parts = Array.isArray(argv) ? argv.filter((item) => item != null) : [];
  if (!parts.length) return "";
  if (kind === "tool") return parts.join(" ");
  if (parts[0] === "shell" && parts.length === 2) return `adb shell ${shellQuoteCommand(parts[1])}`;
  return `adb ${parts.join(" ")}`;
}

function androidCommandSignal(command) {
  const exitCode = Number(command?.exit_code);
  if (!Number.isFinite(exitCode) || exitCode !== 0) return false;
  const id = String(command?.id || "");
  const text = `${command?.stdout || ""}
${command?.stderr || ""}`;
  if (/No result found\.?/i.test(text) && !/SQLiteException|Exception|Permission Denial/i.test(text)) return false;
  // `adb shell am start` exits 0 even when the intent cannot be resolved, and
  // its output echoes the payload. That is not execution evidence.
  if (/Unable to resolve Intent|Activity not started|Error: Activity not started/i.test(text)) return false;
  if (command?.status && ["failed", "skipped"].includes(String(command.status).toLowerCase())) return false;

  // Storage enumeration: only the commands that actually returned data are
  // evidence. `id`, `root`, `wait-for-device`, and `monkey` are setup.
  if (/^storage(?:_deep)?:/.test(id)) {
    if (!/:(?:databases|prefs|files|external)$/i.test(id)) return false;
    return /CREATE TABLE|^###\s|FTST\{|password\s*=|token\s*=|secret|api[_-]?key|value\s*=/im.test(text);
  }

  // Bypass evidence is the hook reporting a bypassed check, not a successful
  // shell command.
  if (/^bypass$/.test(id) || /bypass\./i.test(text)) {
    return /bypassed["']?\s*[:=]\s*true/i.test(text);
  }

  // Everything else is only an exploit signal when it came from an injection
  // payload. A bare `adb shell id` is not a successful attack.
  if (!/:injection:|^injection:/.test(id)) return false;
  if (/injection:static:.*:static-union$/i.test(id) && /name=424242/i.test(text)) return true;
  // A SQL error proves the input reached a query, but it is not a successful
  // extraction check. Count only returned rows, schema leaks, or confirmed
  // execution markers as successful.
  return /(?:Row:\s*\d+[^\n]*(?:CREATE TABLE|sqlite_master|sqlite_version)|CREATE TABLE|root:x:0:0|127\.0\.0\.1\s+localhost|uid=\d+\(|HELIOSCAN|Location:\s*https?:\/\/|Set-Cookie:\s*scan=1|fetched=)/i.test(text);
}

// These modules need Frida or Objection, or a rootable image in practice.
const ANDROID_INSTRUMENTATION_MODULES = new Set([
  "webview", "crypto", "native", "bypass", "telephony", "objection", "storage",
  "logging", "pending_intents", "library_load", "java_hooks", "method_tamper",
  "native_hooks", "auth_token", "api_calls", "idor", "ssl_pinning",
]);

const ANDROID_DEVICE_MODE_FALLBACK = [
  { id: "emulator", label: "Local emulator", description: "AOSP google_apis image with root and Frida support. Installs the uploaded package.", available: true },
  { id: "playstore", label: "Play Store emulator", description: "Google Play image. Sign in to Play, install the licensed app, and scan the installed package. Not rootable, so Frida and Objection modules are unavailable.", available: true },
  { id: "external", label: "External device (ADB)", description: "Install the uploaded build on an already-connected device or emulator. Root/Frida availability depends on the device.", available: false },
];

const ANDROID_API_LEVELS = [24, 26, 28, 30, 31, 32, 33, 34, 35, 36];

const ANDROID_SCAN_CONFIG_OPTIONS = {
  validModuleIds: ANDROID_SCAN_MODULES.map((module) => module.id),
  validDeviceModes: ANDROID_DEVICE_MODE_FALLBACK.map((mode) => mode.id),
  validApiLevels: ANDROID_API_LEVELS,
};

// The current session's explicit selection. Local storage survives reloads but
// can also hold a stale value from an older run, so only this in-memory map
// outranks the review's recorded scan level.
const androidApiLevelSelections = new Map();

function androidApiLevelKey(reviewId) {
  return `helioscan.androidApiLevel:${reviewId}`;
}

function readAndroidApiLevel(reviewId, fallback = 34) {
  const selected = androidApiLevelSelections.get(reviewId);
  if (ANDROID_API_LEVELS.includes(selected)) return selected;
  try {
    const value = Number(localStorage.getItem(androidApiLevelKey(reviewId)));
    return ANDROID_API_LEVELS.includes(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

function writeAndroidApiLevel(reviewId, level) {
  const next = Number(level);
  if (!ANDROID_API_LEVELS.includes(next)) return;
  androidApiLevelSelections.set(reviewId, next);
  try {
    localStorage.setItem(androidApiLevelKey(reviewId), String(next));
  } catch {
    // Storage may be unavailable in hardened modes.
  }
}

function reviewAndroidApiLevel(review, fallback = 34) {
  // Honor the level the user picked in this session, then the last completed
  // scan, then a previous browser selection. A stale local-storage value must
  // never override the review's recorded API level.
  const selected = androidApiLevelSelections.get(review?.id);
  if (ANDROID_API_LEVELS.includes(selected)) return selected;
  const stored = Number(review?.android_scan?.api_level);
  if (ANDROID_API_LEVELS.includes(stored)) return stored;
  return readAndroidApiLevel(review?.id, fallback);
}

function AndroidScanControls({ review, onRun, onControl, onOpen, modules = [], compact = false, apiLevel: controlledApiLevel = null, onApiLevelChange = null, allowedApiLevels = ANDROID_API_LEVELS, deviceMode: controlledDeviceMode = null, onDeviceModeChange = null, deviceModes = null, blockedReason = "", credentialAccountId = null, secondaryAccountId = null, allowStateChanging: controlledAllowStateChanging = null, onAllowStateChangingChange = null, deepUiDiscovery: controlledDeepUiDiscovery = null, onDeepUiDiscoveryChange = null }) {
  const scan = review.android_scan || null;
  const status = scan?.status || null;
  const running = status === "running";
  const paused = status === "paused";
  const active = ["running", "paused", "queued"].includes(status);
  const [apiLevelState, setApiLevelState] = useState(() => reviewAndroidApiLevel(review, 34));
  const apiLevel = controlledApiLevel ?? apiLevelState;
  const setApiLevel = onApiLevelChange || setApiLevelState;
  const [deviceModeState, setDeviceModeState] = useState(() => (
    ["external", "playstore"].includes(review.android_scan?.device_mode) ? review.android_scan.device_mode : "emulator"
  ));
  const deviceMode = controlledDeviceMode ?? deviceModeState;
  const setDeviceMode = onDeviceModeChange || setDeviceModeState;
  const availableDeviceModes = Array.isArray(deviceModes) && deviceModes.length ? deviceModes : ANDROID_DEVICE_MODE_FALLBACK;
  const apiLevelChoices = deviceMode === "playstore"
    ? [34]
    : (Array.isArray(allowedApiLevels) && allowedApiLevels.length ? allowedApiLevels : ANDROID_API_LEVELS);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [showStart, setShowStart] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [existingDevice, setExistingDevice] = useState(null);
  const [externalDevices, setExternalDevices] = useState([]);
  const [externalAdbServer, setExternalAdbServer] = useState("");
  const [externalSerial, setExternalSerial] = useState("");
  const [externalDevicesError, setExternalDevicesError] = useState("");
  const [externalDevicesLoading, setExternalDevicesLoading] = useState(false);
  const [deviceInstance, setDeviceInstance] = useState("new");
  const [instanceTouched, setInstanceTouched] = useState(false);
  const [allowStateChangingState, setAllowStateChangingState] = useState(false);
  const allowStateChanging = controlledAllowStateChanging ?? allowStateChangingState;
  const setAllowStateChanging = onAllowStateChangingChange || setAllowStateChangingState;
  const [deepUiDiscoveryState, setDeepUiDiscoveryState] = useState(false);
  const deepUiDiscovery = controlledDeepUiDiscovery ?? deepUiDiscoveryState;
  const setDeepUiDiscovery = onDeepUiDiscoveryChange || setDeepUiDiscoveryState;
  const reusableDevice = Boolean(existingDevice?.ready
    && !existingDevice?.booting
    && (existingDevice?.mode || "emulator") === deviceMode
    && (!existingDevice?.device_review_id || existingDevice.device_review_id === review.id));

  useEffect(() => {
    if (controlledAllowStateChanging !== null) return;
    setAllowStateChangingState(Boolean(scan?.allow_state_changing));
  }, [scan?.allow_state_changing, controlledAllowStateChanging]);

  useEffect(() => {
    if (controlledDeepUiDiscovery !== null) return;
    setDeepUiDiscoveryState(Boolean(scan?.deep_ui_discovery));
  }, [scan?.deep_ui_discovery, controlledDeepUiDiscovery]);

  useEffect(() => {
    if (!showStart) return undefined;
    let active = true;
    setInstanceTouched(false);
    setExistingDevice(null);
    getAndroidDeviceStatus(review.id)
      .then((next) => { if (active) setExistingDevice(next || null); })
      .catch(() => { if (active) setExistingDevice(null); });
    return () => { active = false; };
  }, [showStart, review.id]);

  useEffect(() => {
    if (!showStart || instanceTouched) return;
    setDeviceInstance(reusableDevice ? "existing" : "new");
  }, [showStart, reusableDevice, instanceTouched]);

  useEffect(() => {
    if (!showStart || deviceMode !== "external") return undefined;
    let active = true;
    setExternalDevicesLoading(true);
    setExternalDevicesError("");
    getAndroidExternalDevices()
      .then((data) => {
        if (!active) return;
        const devices = Array.isArray(data?.devices) ? data.devices : [];
        setExternalDevices(devices);
        setExternalAdbServer(data?.adb_server || "");
        const preferred = devices.find((device) => device.accessible && device.serial === data?.selected_serial)?.serial
          || devices.find((device) => device.accessible && device.selected)?.serial
          || devices.find((device) => device.accessible)?.serial
          || "";
        setExternalSerial(preferred);
        if (!data?.external_configured) {
          setExternalDevicesError("External device mode is not configured. Set the host ADB address in Infrastructure > Runners.");
        } else if (!devices.length) {
          setExternalDevicesError("No external devices are visible. Start host ADB with adb -a -P 5037 nodaemon server.");
        }
      })
      .catch((deviceError) => {
        if (!active) return;
        setExternalDevices([]);
        setExternalDevicesError(deviceError.message || "Could not list external devices.");
      })
      .finally(() => {
        if (active) setExternalDevicesLoading(false);
      });
    return () => { active = false; };
  }, [showStart, deviceMode]);

  useEffect(() => {
    if (deviceMode !== "playstore") return;
    if (Number(apiLevel) !== 34) setApiLevel(34);
  }, [deviceMode, apiLevel, setApiLevel]);

  useEffect(() => {
    if (controlledApiLevel || !scan?.api_level) return;
    const next = Number(scan.api_level);
    setApiLevelState(next);
    writeAndroidApiLevel(review.id, next);
  }, [scan?.api_level, controlledApiLevel, review.id]);

  useEffect(() => {
    if (controlledDeviceMode) return;
    const next = ["external", "playstore"].includes(review.android_scan?.device_mode)
      ? review.android_scan.device_mode
      : "emulator";
    setDeviceModeState((current) => (current === next ? current : next));
  }, [review.android_scan?.device_mode, controlledDeviceMode]);

  async function run() {
    setBusy(true);
    setError("");
    try {
      if (deviceMode === "external") {
        if (!externalSerial) throw new Error("Choose an external device before starting.");
        await saveAndroidExternalDevices({ adb_server: externalAdbServer, serial: externalSerial });
      }
      await onRun(review.id, {
        authorization: true,
        modules: Array.isArray(modules) ? modules : [],
        allow_state_changing: allowStateChanging,
        deep_ui_discovery: Boolean(deepUiDiscovery),
        device_mode: deviceMode || scan?.device_mode || undefined,
        api_level: deviceMode === "external" ? undefined : (Number(apiLevel) || 34),
        external_serial: deviceMode === "external" ? externalSerial : undefined,
        install_external: deviceMode === "external",
        use_installed_app: deviceMode !== "emulator",
        reuse_existing_device: reusableDevice && deviceInstance === "existing",
        credential_account_id: credentialAccountId || undefined,
        secondary_account_id: secondaryAccountId || undefined,
      });
    } catch (runError) {
      const message = runError.message || "Could not start the Android scan.";
      setError(message);
      pushNotification({
        level: "error",
        title: "Android scan",
        message,
        key: `android-scan-start:${review.id}:${message}`,
        ...reviewNotificationContext(review),
        actionLabel: "Open Android scanning",
        tab: "android-scan",
      });
    } finally {
      setBusy(false);
    }
  }

  async function confirmStart() {
    await run();
    setShowStart(false);
  }

  async function control(action) {
    setBusy(true);
    setError("");
    try {
      // Resume/restart reuses the external device already saved in application
      // settings. The device picker only loads when the start dialog is open, so
      // requiring a local serial here silently blocked Resume with no request.
      if ((action === "restart" || action === "resume") && deviceMode === "external" && externalSerial) {
        await saveAndroidExternalDevices({ adb_server: externalAdbServer, serial: externalSerial });
      }
      const payload = action === "restart" || action === "resume"
        ? {
            allow_state_changing: allowStateChanging,
            deep_ui_discovery: Boolean(deepUiDiscovery),
            api_level: deviceMode === "external" ? undefined : (Number(apiLevel) || 34),
            device_mode: deviceMode || undefined,
            external_serial: deviceMode === "external" ? externalSerial : undefined,
            install_external: deviceMode === "external",
            use_installed_app: deviceMode !== "emulator",
            credential_account_id: credentialAccountId || undefined,
            secondary_account_id: secondaryAccountId || undefined,
            ...(Array.isArray(modules) && modules.length ? { modules } : {}),
          }
        : {};
      await onControl(review.id, action, payload);
    } catch (controlError) {
      const message = controlError.message || `Could not ${action} the Android scan.`;
      setError(message);
      pushNotification({ level: "error", title: "Android scan", message, key: `android-scan-control:${review.id}:${message}` });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className={`android-scan-controller${compact ? " compact" : ""}`}>
        <div className="review-actions">
          {!running && !paused && (
            <button
              type="button"
              className="primary compact"
              onClick={() => setShowStart(true)}
              disabled={busy || Boolean(blockedReason)}
              title={blockedReason || ""}
            >
              {busy ? "Starting..." : scan ? "Run again" : "Run Android scan"}
            </button>
          )}
          {running && <button type="button" className="secondary compact" onClick={() => control("pause")} disabled={busy}>Pause</button>}
          {paused && !scan?.approval_required && <button type="button" className="primary compact" onClick={() => control("resume")} disabled={busy}>Resume</button>}
          {active && <button type="button" className="secondary compact" onClick={() => control("cancel")} disabled={busy}>Stop</button>}
          {scan && !active && <button type="button" className="secondary compact" onClick={() => control("restart")} disabled={busy || Boolean(blockedReason)} title={blockedReason || ""}>Restart</button>}
          {onOpen && !compact && <button type="button" className="secondary compact" onClick={onOpen}>Details</button>}
        </div>
      </div>
      {showStart && (
        <div
          className="admin-overlay"
          role="dialog"
          aria-modal="true"
          aria-label="Start Android assessment"
          onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) setShowStart(false); }}
        >
          <div className="admin-panel scan-start-dialog">
            <div className="admin-head">
              <div>
                <div className="eyebrow">Android assessment</div>
                <h2>Start assessment</h2>
              </div>
              <button type="button" className="ghost compact" onClick={() => setShowStart(false)} disabled={busy} aria-label="Close">×</button>
            </div>
            <p className="note">
              You are about to start an Android assessment for <strong>{review.app_name || review.project || review.filename || "this review"}</strong>.
              The selected modules may launch components, open deep links, and change app state.
            </p>
            <div className="android-device-mode scan-start-device">
              <strong>Device</strong>
              <div className="android-device-options">
                {availableDeviceModes.map((mode) => (
                  <label
                    key={mode.id}
                    className={`android-device-option${deviceMode === mode.id ? " selected" : ""}${mode.available === false ? " disabled" : ""}`}
                  >
                    <input
                      type="radio"
                      name="android-start-device-mode"
                      value={mode.id}
                      checked={deviceMode === mode.id}
                      disabled={busy || mode.available === false}
                      onChange={() => setDeviceMode(mode.id)}
                    />
                    <span>
                      <strong>{mode.label}{mode.available === false ? " (unavailable)" : ""}</strong>
                      <small>{mode.description}</small>
                    </span>
                  </label>
                ))}
              </div>
              <small className="note">
                {availableDeviceModes.find((mode) => mode.id === deviceMode)?.description || "Device configuration is applied when the assessment starts."}
              </small>
            </div>
            {deviceMode === "external" && (
              <div className="android-device-mode scan-start-device">
                <strong>External device</strong>
                {externalDevicesLoading && <p className="note">Finding host devices…</p>}
                {!externalDevicesLoading && externalDevicesError && <p className="note">{externalDevicesError}</p>}
                {!externalDevicesLoading && externalDevices.length > 0 && (
                  <div className="android-device-options">
                    {externalDevices.map((device) => (
                      <label
                        key={device.serial}
                        className={`android-device-option${externalSerial === device.serial ? " selected" : ""}${!device.accessible ? " disabled" : ""}`}
                      >
                        <input
                          type="radio"
                          name="android-start-external-device"
                          value={device.serial}
                          checked={externalSerial === device.serial}
                          disabled={busy || !device.accessible}
                          onChange={() => setExternalSerial(device.serial)}
                        />
                        <span>
                          <strong>{device.model || device.serial}{device.selected ? " · default" : ""}</strong>
                          <small>
                            {device.serial}
                            {device.api_level ? ` · API ${device.api_level}` : ""}
                            {device.state ? ` · ${device.state}` : ""}
                            {device.note ? ` · ${device.note}` : ""}
                          </small>
                        </span>
                      </label>
                    ))}
                  </div>
                )}
                <small className="note">The uploaded build is installed on the selected device. External devices keep their own Android and API level.</small>
              </div>
            )}
            {deviceMode === "playstore" && !reusableDevice && (
              <div className="alert warn">
                Play Store setup is one-time per project. Start the Play Store device, sign in to Play, and install the licensed app. The device volume is retained for this project, so future scans keep the installed app and Play sign-in. Reopen this dialog and choose “Use running Play Store device” to skip the reboot too.
              </div>
            )}
            {(deviceMode === "emulator" || deviceMode === "playstore") && reusableDevice && (
              <div className="android-device-mode scan-start-device">
                <strong>{deviceMode === "playstore" ? "Play Store device instance" : "Emulator instance"}</strong>
                <div className="android-device-options">
                  <label className={`android-device-option${deviceInstance === "existing" ? " selected" : ""}`}>
                    <input
                      type="radio"
                      name="android-start-device-instance"
                      value="existing"
                      checked={deviceInstance === "existing"}
                      disabled={busy}
                      onChange={() => { setInstanceTouched(true); setDeviceInstance("existing"); }}
                    />
                    <span>
                      <strong>Use running {deviceMode === "playstore" ? "Play Store device" : "emulator"}</strong>
                      <small>{existingDevice?.mode === "playstore" ? "Play Store · " : ""}API {existingDevice?.api_level || "?"} · already booted · keeps installed apps and sign-in state</small>
                    </span>
                  </label>
                  <label className={`android-device-option${deviceInstance === "new" ? " selected" : ""}`}>
                    <input
                      type="radio"
                      name="android-start-device-instance"
                      value="new"
                      checked={deviceInstance === "new"}
                      disabled={busy}
                      onChange={() => { setInstanceTouched(true); setDeviceInstance("new"); }}
                    />
                    <span>
                      <strong>Start a new {deviceMode === "playstore" ? "Play Store emulator" : "emulator"}</strong>
                      <small>{deviceMode === "playstore"
                        ? "Reboot the project's Play Store device. Its installed apps and Play sign-in are retained."
                        : "Stop the running device and boot a fresh one with the selected API level."}</small>
                    </span>
                  </label>
                </div>
              </div>
            )}
            {deviceMode !== "external" && <label className="settings-check">
              <span>
                <strong>Android API level</strong>
                <small>{deviceMode === "playstore"
                  ? "The Play Store image is API 34. Sign in to Play and install the licensed app before starting."
                  : deviceMode === "external"
                  ? "Used when an emulator is selected. External devices keep their installed Android version."
                  : reusableDevice && deviceInstance === "existing"
                    ? `The running API ${existingDevice?.api_level || "?"} emulator will be reused. Choose “Start a new emulator” to change it.`
                    : "Choose the emulator image for this run. Older API levels may cold boot instead of using a snapshot."}</small>
              </span>
              <select
                value={apiLevel}
                disabled={busy || (reusableDevice && deviceInstance === "existing")}
                onChange={(event) => {
                  const next = Number(event.target.value);
                  setApiLevel(next);
                  writeAndroidApiLevel(review.id, next);
                }}
                style={{ marginLeft: "auto", minWidth: 110 }}
              >
                {apiLevelChoices.map((level) => (
                  <option key={level} value={level}>API {level}</option>
                ))}
              </select>
            </label>}
            <label className="settings-check">
              <input
                type="checkbox"
                checked={allowStateChanging}
                disabled={busy}
                onChange={(event) => setAllowStateChanging(event.target.checked)}
              />
              <span>
                <strong>Allow state-changing probes</strong>
                <small>Required for component launches, deep links, monkey runs, and other actions that change app state.</small>
              </span>
            </label>
            <label className="settings-check">
              <input
                type="checkbox"
                checked={deepUiDiscovery}
                disabled={busy}
                onChange={(event) => setDeepUiDiscovery(event.target.checked)}
              />
              <span>
                <strong>Deep UI/WebView discovery</strong>
                <small>Allow injection checks to crawl beyond the initial screen, open safe internal links/routes, and probe inputs discovered in the WebView DOM. Only enable this for an approved test app.</small>
              </span>
            </label>
            <label className="settings-check">
              <input
                type="checkbox"
                checked={authorized}
                disabled={busy}
                onChange={(event) => setAuthorized(event.target.checked)}
              />
              <span>
                <strong>I have written authorization to test this target</strong>
                <small>Only run this against an environment you are authorized to test.</small>
              </span>
            </label>
            <div className="review-actions scan-start-actions">
              <button type="button" className="secondary" onClick={() => setShowStart(false)} disabled={busy}>Cancel</button>
              <button type="button" className="primary" onClick={confirmStart} disabled={busy || !authorized}>
                {busy ? "Starting..." : "Start assessment"}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}

function AndroidScanOverview({ review, onOpen, onRun, onControl }) {
  const scan = review.android_scan || null;
  const running = scan?.status === "running";
  const modules = Array.isArray(scan?.modules) ? scan.modules : [];
  const counts = scan?.counts || {};
  const coverage = Array.isArray(scan?.coverage) ? scan.coverage : [];
  const done = modules.filter((module) => module.status && module.status !== "queued" && module.status !== "running").length;
  const total = modules.length;
  const pct = total ? Math.round((done / total) * 100) : 0;
  const current = modules.find((module) => module.status === "running");
  const [elapsed, setElapsed] = useState(0);

  useEffect(() => {
    const message = scan?.error;
    if (!message || /interrupted by a service restart/i.test(message)) return;
    pushNotification({
      level: "error",
      title: "Android scan",
      message,
      key: `android-scan:${review.id}:${message}`,
    });
  }, [review.id, scan?.error]);

  useEffect(() => {
    if (!running) {
      setElapsed(0);
      return undefined;
    }
    const started = scan?.started_at ? new Date(scan.started_at).getTime() : Date.now();
    const tick = () => setElapsed(Math.max(0, Math.round((Date.now() - started) / 1000)));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [running, scan?.started_at]);

  return (
    <div className="panel android-scan-overview">
      <div className="preview-head">
        <div>
          <div className="eyebrow">Dynamic Android Scanning</div>
          <h3>{scan ? "On-demand MASTG assessment" : "Not run yet"}</h3>
        </div>
        <Badge tone={ANDROID_SCAN_TONES[scan?.status] || "neutral"}>{scan?.status || "not run"}</Badge>
      </div>

      {!scan ? (
        <div className="android-scan-empty">
          <p>
            <strong>Dynamic validation has not started.</strong>{" "}
            Static findings are not runtime-validated until an Android scan runs.
          </p>
          <p className="muted">Use Run Android scan to select modules and start a device.</p>
        </div>
      ) : (
        <>
          <div className="android-scan-progress">
            <div className="progress-track">
              <div className={running ? "progress-fill indeterminate" : "progress-fill"} style={running ? undefined : { width: `${pct}%` }} />
            </div>
            <div className="progress-label">
              {running ? (
                <><span className="android-spinner" aria-hidden="true" /> Running {current?.label || "modules"} · {elapsed}s elapsed</>
              ) : (
                `${done}/${total} modules complete${scan.duration_ms ? ` · ${Math.round(scan.duration_ms / 1000)}s` : ""}`
              )}
            </div>
          </div>
          <div className="dynamic-counts">
            <span className="mini-severity critical">Confirmed {counts.confirmed || 0}</span>
            <span className="mini-severity low">Completed {counts.completed || 0}</span>
            <span className="mini-severity low">Not reproduced {counts.not_reproduced || 0}</span>
            <span className="mini-severity medium">Inconclusive {counts.inconclusive || 0}</span>
            <span className="mini-severity low">Skipped {counts.skipped || 0}</span>
            <span className="mini-severity high">Failed {counts.failed || 0}</span>
          </div>
          {coverage.some((row) => row.coverage !== "manual") && (() => {
            const tested = coverage.filter((row) => row.coverage !== "manual");
            return (
              <p className="note">
                MASTG: {tested.filter((row) => row.status && row.status !== "queued").length}/{tested.length} tested tests exercised · {tested.filter((row) => row.status === "confirmed").length} confirmed.
              </p>
            );
          })()}
          {modules.length > 0 && (
            <div className="android-overview-modules">
              {modules.map((module) => (
                <span key={module.id} className={`mini-severity ${module.status === "confirmed" ? "critical" : module.status === "failed" ? "high" : module.status === "not_reproduced" ? "low" : "medium"}`}>
                  {module.label || module.id}: {statusLabel(module.status)}
                </span>
              ))}
            </div>
          )}
        </>
      )}

      <AndroidScanControls review={review} onRun={onRun} onControl={onControl} onOpen={onOpen} />
    </div>
  );
}

function DeviceView({ review, apiLevel = null, windowOnly = false, forceOpen = false, onOpenDevice = null, onCloseWindow = null, windowIndex = 0 }) {
  const [device, setDevice] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [imageUrl, setImageUrl] = useState("");
  const [text, setText] = useState("");
  const [tapMarker, setTapMarker] = useState(null);
  const [swipeLine, setSwipeLine] = useState(null);
  const imageRef = useRef(null);
  const pointerRef = useRef(null);
  const urlRef = useRef("");
  const frameBusy = useRef(false);
  const autoInstalled = useRef(false);
  const [windowOpen, setWindowOpen] = useState(false);
  const open = windowOnly ? forceOpen : (onOpenDevice ? false : windowOpen);
  const [screenWidth, setScreenWidth] = useState(320);
  const [screenDetached, setScreenDetached] = useState(false);
  const [unpin, setUnpin] = useState(null);
  const reviewPackage = review.partial?.apk?.package || review.apk?.package || "";

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      try {
        const next = await getAndroidDeviceStatus(review.id);
        if (!cancelled) {
          setDevice(next);
          setError("");
        }
      } catch (statusError) {
        if (!cancelled) setError(statusError.message || "Could not read the device status.");
      }
    };
    load();
    const timer = setInterval(load, 3000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [review.id]);

  const ready = Boolean(device?.ready);
  const booting = Boolean(device?.booting);
  const dynamicMode = ["queued", "running"].includes(review.dynamic?.status) ? review.dynamic?.device_mode : null;
  const preferredMode = dynamicMode || device?.mode || review.android_scan?.device_mode;
  const externalDevice = preferredMode === "external";
  const inUse = Boolean(device?.device_review_id && device.device_review_id !== review.id);
  const suiteActive = Boolean(device?.suite_active);
  const dynamicRunning = ["queued", "running"].includes(review.dynamic?.status);
  const scanRunning = review?.android_scan?.status === "running";
  const deviceBusy = scanRunning || dynamicRunning;
  const leased = Boolean(device?.leased);
  const leasedLabel = device?.leased_review || "another review";
  const canClaim = inUse && !leased && !suiteActive && !booting && !deviceBusy;

  async function loadFrame() {
    if (frameBusy.current) return false;
    frameBusy.current = true;
    try {
      const blob = await getAndroidDeviceScreenshot(review.id);
      const nextUrl = URL.createObjectURL(blob);
      const preload = new Image();
      preload.onload = () => {
        const previous = urlRef.current;
        urlRef.current = nextUrl;
        setImageUrl(nextUrl);
        setError("");
        if (previous) URL.revokeObjectURL(previous);
      };
      preload.onerror = () => URL.revokeObjectURL(nextUrl);
      preload.src = nextUrl;
      return true;
    } catch {
      return false;
    } finally {
      frameBusy.current = false;
    }
  }

  useEffect(() => {
    if (!ready || inUse || externalDevice) return undefined;
    let cancelled = false;
    let timer = null;
    const tick = async () => {
      const ok = await loadFrame();
      if (!cancelled) timer = setTimeout(tick, ok ? 700 : 2000);
    };
    tick();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [ready, inUse, review.id, externalDevice]);

  useEffect(() => () => {
    if (urlRef.current) URL.revokeObjectURL(urlRef.current);
  }, []);

  useEffect(() => {
    if (ready && !inUse) setWindowOpen(true);
    if (!ready) setWindowOpen(false);
  }, [ready, inUse]);

  useEffect(() => {
    // Dynamic verification installs the uploaded build itself. Mark the window
    // as handled so finishing the run does not trigger a second install either.
    if (dynamicRunning) {
      autoInstalled.current = true;
      return;
    }
    if (!shouldAutoInstallReviewDevice({ ready, inUse, externalDevice, scanRunning })) return;
    const apkLike = Boolean(reviewPackage)
      || /\.(apk|apks|xapk|aab|apkm)$/i.test(String(review.filename || ""));
    if (!apkLike) return;
    autoInstalled.current = true;
    installAndroidDeviceApp(review.id).catch(() => {});
  }, [dynamicRunning, externalDevice, ready, inUse, scanRunning, review.id, reviewPackage, review.filename]);

  useEffect(() => {
    if (!windowOnly || !open || ready || booting || busy || inUse) return undefined;
    const timer = setTimeout(() => { start(); }, 700);
    return () => clearTimeout(timer);
  }, [windowOnly, open, ready, booting, busy, inUse]);

  async function start() {
    setBusy(true);
    setError("");
    try {
      setDevice(await startAndroidDevice(review.id, {
        api_level: apiLevel || reviewAndroidApiLevel(review, 34),
        device_mode: preferredMode,
      }));
    } catch (startError) {
      setError(startError.message || "Could not start the device.");
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    setBusy(true);
    setError("");
    try {
      setDevice(await stopAndroidDevice(review.id));
      setImageUrl("");
    } catch (stopError) {
      setError(stopError.message || "Could not stop the device.");
    } finally {
      setBusy(false);
    }
  }

  async function restart() {
    setBusy(true);
    setError("");
    try {
      await stopAndroidDevice(review.id);
      setImageUrl("");
      setDevice(await startAndroidDevice(review.id, {
        api_level: apiLevel || reviewAndroidApiLevel(review, 34),
        device_mode: preferredMode,
      }));
    } catch (restartError) {
      setError(restartError.message || "Could not restart the device.");
    } finally {
      setBusy(false);
    }
  }

  async function send(payload) {
    setError("");
    try {
      await sendAndroidDeviceInput(review.id, payload);
      setTimeout(() => { loadFrame(); }, 120);
    } catch (inputError) {
      setError(inputError.message || "Could not send input to the device.");
    }
  }

  async function installApk() {
    const result = await installAndroidDeviceApp(review.id);
    if (result?.skipped) throw new Error(result.reason || "The APK was not installed.");
    if (result?.error) throw new Error(result.error);
    return result;
  }

  async function installApkFile(file) {
    if (!file) return null;
    const result = await uploadAndroidDeviceApk(review.id, file);
    if (result?.skipped) throw new Error(result.reason || "The APK was not installed.");
    if (result?.error) throw new Error(result.error);
    return result;
  }

  async function rootDevice() {
    const result = await rootAndroidDevice(review.id);
    setDevice((current) => ({ ...current, rooted: Boolean(result?.rooted) }));
    return result;
  }

  async function unrootDevice() {
    const result = await unrootAndroidDevice(review.id);
    setDevice((current) => ({ ...current, rooted: false }));
    return result;
  }

  async function proxyDevice(action) {
    const result = await setAndroidDeviceProxy(review.id, action);
    setDevice((current) => ({
      ...current,
      proxy: result?.proxy || null,
      mitm_running: Boolean(result?.mitm_running),
    }));
    return result;
  }

  async function setProxyAddress(address) {
    const result = await setAndroidDeviceProxy(review.id, "set", address);
    setDevice((current) => ({ ...current, proxy: result?.proxy || null }));
    return result;
  }

  async function installCa() {
    return installAndroidDeviceCa(review.id);
  }

  async function uploadCa(payload) {
    return uploadAndroidDeviceCa(review.id, payload);
  }

  async function fridaDevice(action) {
    const result = await setAndroidDeviceFrida(review.id, action);
    setDevice((current) => ({ ...current, frida_ready: Boolean(result?.frida_ready) }));
    return result;
  }

  async function unpinDevice(packageArg) {
    const packageName = String(packageArg || "").trim() || reviewPackage;
    if (!packageName) throw new Error("This review has no installed package. Install the APK or pass a package: /attack unpin <package>.");
    await setAndroidDeviceProxy(review.id, "start");
    await setAndroidDeviceFrida(review.id, "start");
    const safe = packageName.replace(/[^A-Za-z0-9._-]/g, "_");
    const log = `/data/frida-logs/frida-unpin-${safe}.log`;
    const command = [
      `mkdir -p /data/frida-logs`,
      `: > ${log}`,
      `pkill -f 'frida -U -f ${packageName}' || true`,
      `pkill -f 'frida -U -n ${packageName}' || true`,
      `adb shell am force-stop ${packageName}`,
      `nohup frida -U -f ${packageName} -l /app/frida/bypass.js -l /app/frida/ssl-unpinning.js -l /app/frida/native-ssl-unpinning.js -q -t 300 > ${log} 2>&1 &`,
    ].join("; ");
    await runAndroidDeviceExec(review.id, command);
    const result = { ok: true, package: packageName, log, mode: "spawn" };
    setUnpin(result);
    return result;
  }

  async function stopUnpin() {
    const packageName = unpin?.package || reviewPackage;
    if (packageName) {
      await runAndroidDeviceExec(review.id, `pkill -f 'frida -U -f ${packageName}' || true; pkill -f 'frida -U -n ${packageName}' || true`);
    }
    setUnpin(null);
    return { ok: true };
  }

  async function readUnpinLog(log) {
    const result = await runAndroidDeviceExec(review.id, `tail -n 200 ${log} 2>/dev/null || echo "No unpin log yet."`);
    return { log, tail: result?.stdout || result?.stderr || "" };
  }

  async function scanComponents() {
    if (!reviewPackage) throw new Error("This review has no installed package.");
    const result = await getAndroidComponents(review.id, reviewPackage);
    return { components: result?.components || result || null };
  }

  async function launchComponent(payload) {
    const packageName = reviewPackage;
    if (!packageName) throw new Error("This review has no installed package.");
    const target = `${packageName}/${payload.name}`;
    const command = payload.kind === "activity"
      ? `adb shell am start -n ${target}`
      : payload.kind === "service"
        ? `adb shell am ${Number(review.android_scan?.api_level || 0) > 0 && Number(review.android_scan?.api_level) < 26 ? "startservice" : "start-foreground-service"} -n ${target}`
        : payload.kind === "receiver"
          ? `adb shell am broadcast -n ${target}`
          : `adb shell content query --uri content://${String(payload.authorities || "").split(";")[0]}/`;
    const result = await runAndroidDeviceExec(review.id, command);
    const failed = /Permission Denial|SecurityException|Error:/i.test(`${result?.stdout || ""}\n${result?.stderr || ""}`);
    return { ...result, ok: result?.exit_code === 0 && !failed };
  }

  async function fuzzComponents(kind) {
    const scan = await scanComponents();
    const key = kind === "activity" ? "activities" : kind === "service" ? "services" : kind === "receiver" ? "receivers" : "providers";
    const all = scan.components[key] || [];
    const exported = all.filter((component) => component.exported);
    const targets = (exported.length ? exported : all).slice(0, 20);
    const results = [];
    for (const component of targets) {
      const result = await launchComponent({ kind, name: component.name, authorities: component.authorities });
      results.push({ ...component, ...result, ok: Boolean(result.ok) });
    }
    return { results };
  }

  function pointAt(event) {
    const image = imageRef.current;
    if (!image) return null;
    const mappedWidth = image.naturalWidth || image.width || 720;
    const mappedHeight = image.naturalHeight || image.height || 1280;
    const box = containedImageBox(image, mappedWidth, mappedHeight);
    if (!box || !box.width || !box.height) return null;
    const x = Math.round(((event.clientX - box.left) / box.width) * box.mapWidth);
    const y = Math.round(((event.clientY - box.top) / box.height) * box.mapHeight);
    if (x < 0 || y < 0 || x > box.mapWidth || y > box.mapHeight) return null;
    return { x, y };
  }

  function onPointerDown(event) {
    event.preventDefault();
    event.currentTarget.setPointerCapture?.(event.pointerId);
    const rect = event.currentTarget.getBoundingClientRect();
    const display = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    pointerRef.current = {
      device: pointAt(event),
      display,
    };
    setSwipeLine({ x1: display.x, y1: display.y, x2: display.x, y2: display.y });
  }

  function onPointerMove(event) {
    if (!pointerRef.current) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const display = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    setSwipeLine({
      x1: pointerRef.current.display.x,
      y1: pointerRef.current.display.y,
      x2: display.x,
      y2: display.y,
    });
  }

  async function onPointerUp(event) {
    const start = pointerRef.current;
    pointerRef.current = null;
    const endPoint = pointAt(event);
    if (!start?.device || !endPoint) {
      setSwipeLine(null);
      return;
    }
    const rect = event.currentTarget.getBoundingClientRect();
    const display = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    const distance = Math.hypot(endPoint.x - start.device.x, endPoint.y - start.device.y);
    if (distance < 12) {
      setSwipeLine(null);
      setTapMarker({ id: Date.now(), ...display });
      setTimeout(() => setTapMarker(null), 350);
      await send({ action: "tap", x: endPoint.x, y: endPoint.y });
    } else {
      setSwipeLine({ x1: start.display.x, y1: start.display.y, x2: display.x, y2: display.y });
      setTimeout(() => setSwipeLine(null), 300);
      await send({
        action: "swipe",
        x1: start.device.x,
        y1: start.device.y,
        x2: endPoint.x,
        y2: endPoint.y,
        duration: 300,
      });
    }
  }

  function onPointerCancel() {
    pointerRef.current = null;
    setSwipeLine(null);
  }

  async function submitText(event) {
    event.preventDefault();
    const value = text.trim();
    if (!value) return;
    await send({ action: "text", text: value });
    setText("");
  }

  if (!ready && !windowOnly) {
    return (
      <div className="device-bar">
        <div className="device-bar-main">
          <span className="eyebrow">Android device</span>
          <strong>{booting ? (externalDevice ? "Connecting…" : "Starting…") : inUse ? "In use" : (externalDevice ? "Not connected" : "Stopped")}</strong>
        </div>
        {error ? (
          <span className="device-bar-error">{error}</span>
        ) : booting ? (
          <span className="device-status">{externalDevice ? "Waiting for the external device…" : "Starting emulator…"}</span>
        ) : inUse && leased ? (
          <span className="device-status">In use by {leasedLabel}</span>
        ) : inUse && canClaim ? (
          <button type="button" className="primary compact" disabled={busy} onClick={start}>{busy ? "Claiming…" : "Use device"}</button>
        ) : inUse ? (
          <span className="device-status">Busy</span>
        ) : (
          <button type="button" className="primary compact" disabled={busy || inUse || deviceBusy} onClick={start}>{busy ? "Starting…" : "Start device"}</button>
        )}
      </div>
    );
  }

  const statusLabel = booting
    ? (externalDevice ? "Connecting…" : "Starting…")
    : inUse ? "In use" : ready ? "Ready" : (externalDevice ? "Not connected" : "Stopped");
  const deviceActions = (
    <>
      <button type="button" className="ghost compact" disabled={busy || booting || inUse || deviceBusy} onClick={start}>Start</button>
      <button type="button" className="ghost compact" disabled={busy || !ready || inUse || deviceBusy} onClick={stop}>Stop</button>
      <button type="button" className="ghost compact" disabled={busy || inUse || dynamicRunning} onClick={restart}>Restart</button>
    </>
  );
  const screenPane = (
    <div className="device-screen-wrap">
      {imageUrl ? (
        <div className="device-screen-stage">
          <img
            ref={imageRef}
            className="device-screen"
            src={imageUrl}
            alt="Android device screen"
            draggable={false}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerCancel}
          />
          {swipeLine && (
            <svg className="device-swipe-line" aria-hidden="true">
              <line x1={swipeLine.x1} y1={swipeLine.y1} x2={swipeLine.x2} y2={swipeLine.y2} />
            </svg>
          )}
          {tapMarker && (
            <span
              className="device-tap-marker"
              style={{ left: `${tapMarker.x}px`, top: `${tapMarker.y}px` }}
            />
          )}
        </div>
      ) : (
        <div className="device-screen-placeholder">
          {booting ? (
            <>
              <span className="android-spinner" aria-hidden="true" />
              Starting Android…
            </>
          ) : inUse ? "Device is in use" : "Waiting for the first frame…"}
        </div>
      )}
    </div>
  );
  return (
    <section className={windowOnly ? "device-bar device-bar-window-only" : "device-bar"}>
      <div className="device-bar-main">
        <span className="eyebrow">Android device</span>
        <strong>{statusLabel}</strong>
        {device?.rooted ? <span className="note">rooted</span> : null}
        {device?.proxy ? <span className="note">proxy {device.proxy}</span> : null}
      </div>
      <div className="device-view-actions">
        {error ? <span className="device-bar-error">{error}</span> : null}
        {inUse && leased ? (
          <span className="device-status">In use by {leasedLabel}</span>
        ) : inUse && canClaim ? (
          <button type="button" className="primary compact" disabled={busy} onClick={start}>{busy ? "Claiming…" : "Use device"}</button>
        ) : inUse ? (
          <span className="device-status">Busy</span>
        ) : ready ? (
          <>
            <button type="button" className="secondary compact" data-keep-device-windows onClick={() => (onOpenDevice ? onOpenDevice(review.id) : setWindowOpen(true))}>Open device</button>
            <button type="button" className="secondary compact" disabled={busy || deviceBusy} onClick={stop}>{busy ? "Stopping…" : "Stop"}</button>
          </>
        ) : (
          <button type="button" className="primary compact" disabled={busy || inUse || deviceBusy} onClick={start}>{busy || booting ? "Starting…" : "Start device"}</button>
        )}
      </div>
      {open && (ready || windowOnly) && !inUse && (
        <DeviceWorkspace
          title={`${externalDevice ? "External device" : "Android emulator"} — ${review.app_name || review.project || review.filename || review.id.slice(0, 8)}`}
          status={statusLabel}
          onClose={() => { setWindowOpen(false); onCloseWindow?.(); }}
          index={windowIndex}
          storageKey={windowOnly ? `review:${review.id}:global` : `review:${review.id}`}
          reviewId={review.id}
        >
          <div className={`device-view-layout${screenDetached ? " screen-detached" : ""}${externalDevice ? " external-device" : ""}`} style={{ "--screen-width": `${screenWidth}px` }}>
            {!screenDetached && !externalDevice && screenPane}
            <div className="device-controls">
              {externalDevice && (
                <div className="external-device-connect">
                  <strong>External device controls</strong>
                  <p className="note">
                    The embedded emulator screen is disabled because this device is running outside the runner. The ADB and
                    control buttons below still target it.
                  </p>
                  <code className="device-connect-command">adb -s {device?.serial || "emulator-5554"} shell</code>
                  <code className="device-connect-command">scrcpy -s {device?.serial || "emulator-5554"}</code>
                  {device?.adb_server ? <small className="note">ADB server: {device.adb_server}</small> : null}
                </div>
              )}
              <div className="device-controls-top">
                <div className="device-text-block">
                  <span className="device-text-label">{externalDevice ? "External device" : "Connect from this machine"}</span>
                  {externalDevice ? (
                    <>
                      <code className="device-connect-command">adb -s {device?.serial || "emulator-5554"} shell</code>
                      <code className="device-connect-command">scrcpy -s {device?.serial || "emulator-5554"}</code>
                    </>
                  ) : (
                    <>
                      <code className="device-connect-command">adb connect 127.0.0.1:{device?.adb_host_port || device?.adb_proxy_port || device?.playstore_adb_proxy_port || 5556}</code>
                      <code className="device-connect-command">scrcpy -s 127.0.0.1:{device?.adb_host_port || device?.adb_proxy_port || device?.playstore_adb_proxy_port || 5556}</code>
                    </>
                  )}
                </div>
                <div className="device-control-actions">{deviceActions}</div>
              </div>
              {!externalDevice && <div className="device-screen-size">
                <span className="device-text-label">Screen</span>
                <input type="range" min="240" max="640" step="20" value={screenWidth} onChange={(event) => setScreenWidth(Number(event.target.value))} />
                <button type="button" className="ghost compact" onClick={() => setScreenDetached((value) => !value)}>
                  {screenDetached ? "Dock screen" : "Detach screen"}
                </button>
              </div>}
              <div className="device-keypad">
                <button type="button" className="secondary compact" onClick={() => send({ action: "key", keycode: "HOME" })}>Home</button>
                <button type="button" className="secondary compact" onClick={() => send({ action: "key", keycode: "BACK" })}>Back</button>
                <button type="button" className="secondary compact" onClick={() => send({ action: "key", keycode: "APP_SWITCH" })}>Recents</button>
                <button type="button" className="secondary compact" onClick={() => send({ action: "key", keycode: "ENTER" })}>Enter</button>
              </div>
              <div className="device-text-block">
                <span className="device-text-label">Type on device</span>
                <form className="device-text" onSubmit={submitText}>
                  <input
                    type="text"
                    value={text}
                    maxLength={200}
                    placeholder="Tap a field, type, then press Enter"
                    onChange={(event) => setText(event.target.value)}
                    onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); submitText(event); } }}
                  />
                  <button type="submit" className="secondary compact">Send</button>
                </form>
              </div>
              <DeviceTerminal
                ready={ready && !inUse}
                onAdb={(command) => runAndroidDeviceAdb(review.id, command)}
                onExec={(command) => runAndroidDeviceExec(review.id, command)}
                onCleanApps={() => cleanAndroidDevice(review.id)}
                onRoot={rootDevice}
                onUnroot={unrootDevice}
                onProxy={proxyDevice}
                onCa={installCa}
                onUploadCa={uploadCa}
                onFrida={fridaDevice}
                onListFridaScripts={() => listAndroidDeviceFridaScripts(review.id)}
                onUploadFridaScript={(filename, content) => uploadAndroidDeviceFridaScript(review.id, { filename, content })}
                onFridaChain={(pkg, scripts, duration) => startAndroidDeviceFridaChain(review.id, { package: pkg, scripts, duration })}
                onFridaStop={(pkg) => stopAndroidDeviceFridaChain(review.id, pkg)}
                rooted={Boolean(device?.rooted)}
                fridaReady={Boolean(device?.frida_ready)}
                proxy={device?.proxy || null}
                mitm={device?.mitm || null}
                onSetProxy={setProxyAddress}
                onUnpin={unpinDevice}
                onUnpinStop={stopUnpin}
                onUnpinLog={readUnpinLog}
                unpin={unpin}
                onScanComponents={scanComponents}
                onLaunchComponent={launchComponent}
                onFuzzComponents={fuzzComponents}
                componentsCacheKey={`review:${review.id}`}
                activityApi={{
                  list: () => getReviewActivity(review.id),
                  add: (entry) => addReviewActivity(review.id, entry),
                  clear: () => clearReviewActivity(review.id),
                }}
                onModule={async (moduleId, options) => {
                  const next = await runAndroidScan(review.id, {
                    authorization: true,
                    modules: [moduleId],
                    allow_state_changing: Boolean(options?.allowStateChanging),
                    device_mode: review.android_scan?.device_mode || undefined,
                    use_installed_app: review.android_scan?.use_installed_app,
                  });
                  return next?.android_scan || next;
                }}
                onModuleStatus={async () => {
                  const next = await getReview(review.id);
                  return next?.android_scan || null;
                }}
                defaultPackage={reviewPackage}
                installAction={installApk}
                installFileAction={installApkFile}
                onPull={(devicePath) => pullAndroidDeviceFile(review.id, devicePath)}
                onMitmLog={(options) => getAndroidDeviceMitmLog(review.id, 100, Boolean(options?.includeNoise))}
                fileUrl={(relativePath) => androidDeviceFileUrl(review.id, relativePath)}
              />
            </div>
          </div>
        </DeviceWorkspace>
      )}
      {open && !inUse && screenDetached && (
        <DeviceWorkspace
          title={`Android emulator screen — ${review.app_name || review.project || review.filename || review.id.slice(0, 8)}`}
          status={statusLabel}
          onClose={() => setScreenDetached(false)}
          index={windowIndex + 1}
          storageKey={`review:${review.id}:screen`}
          reviewId={review.id}
          className="screen-window"
        >
          <div className="detached-screen-shell">
            <div className="detached-screen-body">{screenPane}</div>
            <DeviceScreenControls disabled={!ready || inUse} onKey={(keycode) => send({ action: "key", keycode })} />
          </div>
        </DeviceWorkspace>
      )}
    </section>
  );
}


function frameworkFocusActions(text, kind) {
  const value = String(text || "");
  const actions = [];
  const add = (action) => { if (!actions.some((item) => item.id === action.id)) actions.push(action); };
  if (kind === "static") {
    if (/assemblies\/|managed assembl|\.dll|ILSpy|dnSpy|xamarin|maui|\.net/i.test(value)) add({ id: "dotnet", type: "framework", action: "dotnet", label: "Extract .NET assemblies" });
    if (/flutter|dart|libapp|flutter_assets/i.test(value)) add({ id: "flutter", type: "framework", action: "flutter", label: "Extract Flutter artifacts" });
    if (/hermes|react native|expo|index\.android\.bundle|jsbundle/i.test(value)) add({ id: "hermes", type: "framework", action: "hermes", label: "Extract JS/Hermes bundle" });
    if (/unity|il2cpp|global-metadata/i.test(value)) add({ id: "unity", type: "framework", action: "unity", label: "Extract Unity/IL2CPP artifacts" });
    if (/cordova|capacitor|assets\/public|assets\/www/i.test(value)) add({ id: "cordova", type: "framework", action: "cordova", label: "Extract WebView bundle" });
    if (/native librar|lib\/|\.so\b/i.test(value)) add({ id: "native-framework", type: "framework", action: "native", label: "Extract native libraries" });
    if (/manifest/i.test(value)) add({ id: "manifest", type: "view", view: "manifest", label: "Open manifest" });
    if (/assemblies\/|managed assembl|\.dll/i.test(value)) add({ id: "assemblies", type: "browse", path: "assemblies", label: "Open assemblies folder" });
    if (/native librar|lib\/|\.so\b/i.test(value)) add({ id: "native", type: "browse", path: "lib", label: "Open native libraries" });
    if (/assets\/|asset pack|bundle|flutter_assets|res\/|resources/i.test(value)) add({ id: "assets", type: "browse", path: "assets", label: "Open assets" });
    if (/decompile|ILSpy|dnSpy|managed IL|managed assembl|search|secrets|endpoints|string/i.test(value)) add({ id: "search", type: "search", query: /assemblies|managed|ILSpy|dnSpy/i.test(value) ? "assemblies" : "", label: "Search APK" });
    if (!actions.length) add({ id: "browse", type: "browse", path: "", label: "Browse package" });
  } else {
    if (/webview/i.test(value)) add({ id: "webview", type: "module", module: "webview", label: "Run WebView hooks" });
    if (/network|traffic|httpclient|proxy|capture/i.test(value)) add({ id: "network", type: "module", module: "network", label: "Capture network" });
    if (/tls|ssl|pinning|certificate/i.test(value)) add({ id: "tls", type: "module", module: "ssl_pinning", label: "Run TLS validation" });
    if (/storage|preferences|database|filesystem|files|keystore/i.test(value)) add({ id: "storage", type: "module", module: "storage_deep", label: "Run storage inspection" });
    if (/deep link|app link|intent/i.test(value)) add({ id: "links", type: "module", module: "deep_links", label: "Run deep-link validation" });
    if (/component|activity|service|provider|receiver/i.test(value)) add({ id: "components", type: "module", module: "components", label: "Run component reachability" });
    if (/java|frida|runtime|bridge/i.test(value)) add({ id: "java", type: "module", module: "java_hooks", label: "Run Java hooks" });
    if (/native/i.test(value)) add({ id: "native-hooks", type: "module", module: "native_hooks", label: "Run native hooks" });
    if (/managed|mono|\.net|xamarin|maui/i.test(value)) add({ id: "mono", type: "module", module: "mono_hooks", label: "Run Mono hooks" });
    add({ id: "runtime-probe", type: "module", module: "runtime_probe", label: "Probe runtime" });
  }
  return actions.slice(0, 4);
}

function uniqueFocusActions(items, kind) {
  const seen = new Map();
  for (const item of items || []) {
    for (const action of frameworkFocusActions(item, kind)) {
      if (!seen.has(action.id)) seen.set(action.id, action);
    }
  }
  return [...seen.values()];
}

function focusActionDescription(action) {
  const moduleText = {
    mono_hooks: "Hooks Mono/.NET managed methods and records the calls it sees.",
    java_hooks: "Hooks Java and Android framework methods in the running app.",
    native_hooks: "Hooks exported functions in the app's native libraries.",
    network: "Captures HTTP(S) requests through the Android proxy.",
    runtime_probe: "Detects Flutter, React Native, Unity, Mono, and other runtime modules on the device.",
    webview: "Hooks WebView navigation and JavaScript bridge calls.",
    ssl_pinning: "Tests certificate pinning and TLS validation behavior.",
    storage_deep: "Inspects app-private files, preferences, and databases.",
    deep_links: "Exercises exported deep links and intent handling.",
    components: "Tests exported activities, services, receivers, and providers.",
  };
  if (action.type === "module") {
    return `Runs on the local Android emulator/device. ${moduleText[action.module] || "Runs the selected Frida module."}`;
  }
  if (action.type === "framework") {
    return "Runs an extraction job on the uploaded APK and returns downloadable artifacts.";
  }
  if (action.type === "browse") {
    return `Opens the APK explorer at the ${action.path || "package root"} folder.`;
  }
  if (action.type === "search") {
    return `Opens the APK search for ${action.query ? `"${action.query}"` : "package contents"}.`;
  }
  if (action.type === "view") {
    return "Opens the decoded artifact view.";
  }
  return "Runs this action against the uploaded package.";
}

function ApkExplorerPanel({ review, onRunAndroidModule = null }) {
  const [view, setView] = useState("manifest");
  const [manifest, setManifest] = useState("");
  const [manifestError, setManifestError] = useState("");
  const [tree, setTree] = useState(null);
  const [decoded, setDecoded] = useState({ java: null, smali: null });
  const [selected, setSelected] = useState(null);
  const [preview, setPreview] = useState(null);
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [focusBusy, setFocusBusy] = useState("");
  const [focusNotice, setFocusNotice] = useState("");
  const [focusArtifacts, setFocusArtifacts] = useState([]);
  const [pseudoData, setPseudoData] = useState(null);
  const [pseudoBusy, setPseudoBusy] = useState(false);
  const [pseudoGenerating, setPseudoGenerating] = useState(false);
  const [pseudoError, setPseudoError] = useState("");
  const [pseudoKind, setPseudoKind] = useState("classes");
  const [pseudoQuery, setPseudoQuery] = useState("");
  const [selectedMapping, setSelectedMapping] = useState(null);
  const androidBusy = ["running", "queued", "paused"].includes(review.android_scan?.status);
  const frameworkProfile = review.partial?.apk?.framework_profile || null;
  const deobfuscation = review.partial?.apk?.deobfuscation || null;
  const pseudoMapping = deobfuscation?.pseudo_mapping || null;
  const hasRealMapping = Boolean(deobfuscation?.mapping_uploaded || deobfuscation?.mapping_file);
  const pseudoAvailable = !hasRealMapping && (pseudoMapping?.status === "generated" || Boolean(deobfuscation?.detected));
  const canLoadPseudoMapping = pseudoAvailable;
  const pseudoGenerated = pseudoMapping?.status === "generated" || pseudoData?.status === "generated";
  const pseudoSummary = pseudoData?.summary || pseudoMapping?.summary || {};
  const obfuscator = review.partial?.apk?.defenses?.obfuscator || null;

  useEffect(() => {
    let active = true;
    let manifestTimer = null;
    setError("");
    setManifestError("");
    setManifest("");
    setTree(null);
    setDecoded({ java: null, smali: null });
    setSelected(null);
    setPreview(null);
    getApkTree(review.id)
      .then((listing) => {
        if (!active) return;
        setTree(listing);
        const target = new URLSearchParams(window.location.search).get("apk");
        if (!target) return;
        const entry = (listing.entries || []).find((item) => item.path === target || item.path.endsWith(`/${target}`));
        if (!entry) return;
        setView("apk");
        setQuery("");
        void openEntry("apk", entry);
      })
      .catch((loadError) => { if (active) setError(loadError.message || "Could not load APK contents."); });
    const loadManifest = () => {
      getApkManifest(review.id)
        .then((xml) => {
          if (!active) return;
          setManifest(xml);
          setManifestError("");
        })
        .catch((loadError) => {
          if (!active) return;
          if ([404, 409].includes(loadError.status)) {
            setManifestError("");
            manifestTimer = window.setTimeout(loadManifest, 3000);
            return;
          }
          setManifestError(loadError.message || "Manifest is not available.");
        });
    };
    loadManifest();
    return () => { active = false; if (manifestTimer) window.clearTimeout(manifestTimer); };
  }, [review.id]);

  function browseFocus(pathValue) {
    setView("apk");
    setQuery(pathValue || "");
    setSelected(null);
    setPreview(null);
    const entry = (tree?.entries || []).find((item) => item.path === pathValue || item.path.endsWith(`/${pathValue}`));
    if (entry) void openEntry("apk", entry);
  }

  async function runFocusModule(moduleId) {
    if (!onRunAndroidModule) return;
    setFocusBusy(moduleId);
    setFocusNotice("");
    try {
      await onRunAndroidModule(moduleId);
      setFocusNotice(`Started Android validation module: ${moduleId}.`);
    } catch (focusError) {
      setFocusNotice(focusError.message || "Could not start the Android module.");
    } finally {
      setFocusBusy("");
    }
  }

  async function runFocusFramework(action) {
    setFocusBusy(action);
    setFocusNotice("");
    setFocusArtifacts([]);
    try {
      const result = await runFrameworkAction(review.id, action);
      setFocusArtifacts(Array.isArray(result.artifacts) ? result.artifacts : []);
      setFocusNotice(result.summary || "Framework analysis completed.");
    } catch (error) {
      setFocusNotice(error.message || "Framework analysis failed.");
    } finally {
      setFocusBusy("");
    }
  }

  function focusAction(action) {
    if (!action) return;
    if (action.type === "view") { setView(action.view); return; }
    if (action.type === "browse") { browseFocus(action.path); return; }
    if (action.type === "search") { setView("apk"); setQuery(action.query || ""); return; }
    if (action.type === "module") { void runFocusModule(action.module); }
    if (action.type === "framework") { void runFocusFramework(action.action); }
  }

  async function loadDecoded(kind) {
    try {
      const listing = await getApkDecodedTree(review.id, kind);
      setDecoded((current) => ({ ...current, [kind]: listing }));
      return listing;
    } catch (loadError) {
      setError(loadError.message || "Could not load decoded output.");
      return null;
    }
  }

  useEffect(() => {
    if (!canLoadPseudoMapping) {
      setPseudoData(null);
      setPseudoError("");
      return undefined;
    }
    let active = true;
    setPseudoBusy(true);
    setPseudoError("");
    getApkPseudoMapping(review.id)
      .then((data) => { if (active) setPseudoData(data); })
      .catch((loadError) => {
        if (!active) return;
        if (loadError?.status === 404) setPseudoData(null);
        else setPseudoError(loadError.message || "Could not load pseudo-mapping.");
      })
      .finally(() => { if (active) setPseudoBusy(false); });
    return () => { active = false; };
  }, [review.id, canLoadPseudoMapping, pseudoMapping?.duration_ms]);

  async function generatePseudoMapping() {
    setPseudoGenerating(true);
    setPseudoError("");
    try {
      const data = await generateApkPseudoMapping(review.id);
      setPseudoData(data);
      if (data?.status && data.status !== "generated") {
        setPseudoError(data.reason || `Pseudo-mapping was not generated (${data.status}).`);
      }
    } catch (loadError) {
      setPseudoError(loadError.message || "Could not generate pseudo-mapping.");
    } finally {
      setPseudoGenerating(false);
    }
  }

  useEffect(() => {
    if (view !== "java" && view !== "smali") return undefined;
    if (decoded[view]?.available) return undefined;
    let active = true;
    let timer = null;
    const tick = async () => {
      const listing = await loadDecoded(view);
      if (!active) return;
      if (listing?.preparing) {
        timer = window.setTimeout(tick, 4000);
        return;
      }
      if (!listing?.available) {
        // No worker decode in flight: start one automatically. The user should
        // never have to click "Decompile" just to read the package.
        await decode(view);
      }
    };
    tick();
    return () => { active = false; if (timer) window.clearTimeout(timer); };
  }, [view, review.id]);

  async function openEntry(source, entry) {
    setBusy("preview");
    setError("");
    setSelected({ source, path: entry.path });
    try {
      const body = source === "apk"
        ? await getApkEntry(review.id, entry.path)
        : await getApkDecodedFile(review.id, source, entry.path);
      setPreview(body);
    } catch (previewError) {
      setPreview({
        error: previewError.message || "Could not read this file.",
        status: previewError.status || null,
        path: entry.path,
      });
    } finally {
      setBusy("");
    }
  }

  async function decode(kind) {
    setBusy(kind);
    setError("");
    try {
      const result = await decodeApk(review.id, kind);
      setDecoded((current) => ({ ...current, [kind]: result.tree }));
    } catch (decodeError) {
      setError(decodeError.message || "Could not decode the APK.");
    } finally {
      setBusy("");
    }
  }

  // Jump from a DEX entry to the readable view. apktool writes classes.dex to
  // smali/ and classes2.dex to smali_classes2/, so pre-filter the Smali tree.
  function openDecoded(kind, dexPath = "") {
    setView(kind);
    setSelected(null);
    setPreview(null);
    if (kind === "smali" && dexPath) {
      const base = dexPath.replace(/\.dex$/i, "");
      setQuery(base === "classes" ? "smali/" : `smali_${base}/`);
    } else {
      setQuery("");
    }
  }

  const pseudoClassByFile = useMemo(() => {
    const map = new Map();
    for (const row of pseudoData?.mappings?.classes || []) {
      if (row?.file) map.set(apkJavaFileKey(row.file), row);
    }
    return map;
  }, [pseudoData]);
  const matchesFile = useCallback((entry, needle) => {
    if (String(entry.path || "").toLowerCase().includes(needle)) return true;
    if (view !== "java") return false;
    const pseudo = pseudoClassByFile.get(apkJavaFileKey(entry.path));
    return Boolean(pseudo && `${pseudo.original} ${pseudo.suggested} ${pseudo.suggested_name || ""}`.toLowerCase().includes(needle));
  }, [view, pseudoClassByFile]);
  const getFilePseudo = useCallback((entry) => (
    view === "java" ? pseudoClassByFile.get(apkJavaFileKey(entry.path)) || null : null
  ), [view, pseudoClassByFile]);

  async function openPseudoSource(row) {
    const relative = apkJavaFileKey(row?.file);
    if (!relative) return;
    setView("java");
    setQuery(relative);
    setSelected(null);
    setPreview(null);
    let listing = decoded.java;
    if (!listing?.available) listing = await loadDecoded("java");
    const entries = listing?.entries || [];
    const entry = entries.find((item) => item.path === `sources/${relative}`)
      || entries.find((item) => item.path.endsWith(`/${relative}`))
      || entries.find((item) => item.path === relative);
    if (entry) await openEntry("java", entry);
  }

  const entries = view === "apk"
    ? (tree?.entries || [])
    : (decoded[view]?.entries || []);
  const selectedPath = selected?.source === (view === "apk" ? "apk" : view) ? selected.path : "";
  const selectedPseudo = view === "java" && selected?.source === "java"
    ? pseudoClassByFile.get(apkJavaFileKey(selected.path)) || null
    : null;
  const decodeProgress = decoded[view]?.progress;
  const decodeProgressText = decodeProgress?.files
    ? ` · ${decodeProgress.files.toLocaleString()} files${decodeProgress.elapsed_ms ? ` · ${Math.floor(decodeProgress.elapsed_ms / 1000)}s` : ""}`
    : "";

  const tabs = [
    ["manifest", "Manifest"],
    ["apk", "APK files"],
    ["java", "Java"],
    ["smali", "Smali"],
    ...(pseudoAvailable ? [["pseudo", "Pseudo-map"]] : []),
  ];

  function renderFocusItems(items, kind) {
    const list = items || [];
    if (!list.length) return null;
    const actions = uniqueFocusActions(list, kind);
    return (
      <div className="apk-focus-section">
        <ul className="apk-focus-list">
          {list.map((item) => <li key={item}>{item}</li>)}
        </ul>
        {actions.length > 0 && (
          <div className="apk-focus-toolbar">
            <span className="apk-focus-toolbar-label">Actions</span>
            <div className="apk-focus-actions">
              {actions.map((action) => (
                <button
                  key={action.id}
                  type="button"
                  className={`${action.type === "framework" || action.type === "module" ? "primary" : "secondary"} compact focus-action-button`}
                  disabled={(action.type === "module" && (Boolean(focusBusy) || androidBusy || !onRunAndroidModule))
                    || (action.type === "framework" && Boolean(focusBusy))}
                  title={action.type === "module" && androidBusy
                    ? "An Android scan is already running or paused."
                    : `${action.label} — ${focusActionDescription(action)}`}
                  aria-label={`${action.label}: ${focusActionDescription(action)}`}
                  onClick={() => focusAction(action)}
                >
                  {focusBusy === (action.module || action.action) ? "Running…" : action.label}
                </button>
              ))}
            </div>
            <p className="apk-focus-caption">
              {kind === "static"
                ? "These run against the uploaded APK. Extraction returns downloadable files; browse/search only opens the explorer."
                : "These run against the local Android emulator/device. They require an Android scan and can change app state."}
            </p>
            <details className="apk-focus-help">
              <summary>What each action does</summary>
              <ul>
                {actions.map((action) => (
                  <li key={action.id}><strong>{action.label}</strong> — {focusActionDescription(action)}</li>
                ))}
              </ul>
            </details>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="panel apk-explorer">
      <div className="preview-head">
        <h3>APK explorer</h3>
        <div className="apk-explorer-tabs">
          {tabs.map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={view === id ? "ghost active" : "ghost"}
              onClick={() => { setView(id); setSelected(null); setPreview(null); setQuery(""); setSelectedMapping(null); }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      {error && <div className="alert error">{error}</div>}

      {(deobfuscation?.detected || deobfuscation?.mapping_uploaded) && (view === "java" || view === "smali") && (
        <p className="note" style={{ margin: "6px 0 10px" }}>
          <strong>Obfuscation:</strong>{" "}
          {deobfuscation?.mapping_uploaded
            ? `Uploaded mapping ${deobfuscation.mapping_file || "mapping.txt"}${deobfuscation.mapping_entries ? ` (${deobfuscation.mapping_entries} entries)` : ""}${deobfuscation.mapping_applied ? " applied" : " present"}.`
            : deobfuscation?.mapping_file
              ? `Mapping file: ${deobfuscation.mapping_file}.`
              : pseudoGenerated
                ? `Optional heuristic pseudo-mapping: ${pseudoSummary.class_suggestions || 0} class, ${pseudoSummary.method_suggestions || 0} method, ${pseudoSummary.field_suggestions || 0} field suggestion(s) in _decompiled/unmangled/ (analyst navigation only; inferred names, not the original mapping, never used for findings).`
                : `${obfuscator || "R8/ProGuard"} detected. No mapping.txt is packaged; upload a mapping when available to restore original class and method names. The Pseudo-map tab can generate optional analyst-only navigation hints on demand.`}
        </p>
      )}

      {frameworkProfile?.primary && (
        <details className="apk-framework">
          <summary>
            Framework profile: <strong>{frameworkProfile.primary.label}</strong>
            {frameworkProfile.frameworks?.length > 1 ? ` · ${frameworkProfile.frameworks.length} signals` : ""}
          </summary>
          <p>{frameworkProfile.primary.summary}</p>
          <div className="apk-framework-grid">
            <div>
              <strong>Static focus</strong>
              {renderFocusItems(frameworkProfile.primary.staticFocus, "static")}
            </div>
            <div>
              <strong>Dynamic focus</strong>
              {renderFocusItems(frameworkProfile.primary.dynamicFocus, "dynamic")}
            </div>
          </div>
          {focusNotice || frameworkProfile.primary.limitations?.length || frameworkProfile.primary.evidence?.length ? (
            <div className="apk-focus-meta">
              {focusNotice && (
                <div className="apk-focus-meta-row">
                  <span>Status</span>
                  <strong>{focusNotice}</strong>
                </div>
              )}
              {frameworkProfile.primary.limitations?.length ? (
                <div className="apk-focus-meta-row">
                  <span>Limits</span>
                  <p>{frameworkProfile.primary.limitations.join(" ")}</p>
                </div>
              ) : null}
              {frameworkProfile.primary.evidence?.length ? (
                <div className="apk-focus-meta-row">
                  <span>Evidence</span>
                  <code>{(frameworkProfile.primary.evidence || []).join(", ")}</code>
                </div>
              ) : null}
            </div>
          ) : null}
          {focusArtifacts.length > 0 && (
            <div className="apk-focus-artifacts">
              {focusArtifacts.slice(0, 12).map((artifact) => (
                <a key={artifact.path} href={frameworkArtifactUrl(review.id, artifact.path)} target="_blank" rel="noreferrer">
                  <span>{artifact.label || artifact.path}</span>
                  <small>{[artifact.kind, artifact.bytes ? `${Math.max(1, Math.round(artifact.bytes / 1024))} KB` : null].filter(Boolean).join(" · ")}</small>
                </a>
              ))}
            </div>
          )}
        </details>
      )}

      {view === "manifest" && (
        <>
          {manifest ? (
            <>
              <div className="context-actions">
                <span className="note">Decoded AndroidManifest.xml from the uploaded package.</span>
                <a className="secondary" href={apkManifestUrl(review.id)} target="_blank" rel="noreferrer">Open raw</a>
                <a className="secondary" href={apkManifestUrl(review.id, true)}>Download</a>
              </div>
              <VaultMarkedPre className="apk-code" text={manifest} />
            </>
          ) : manifestError ? (
            <div className="alert error">{manifestError}</div>
          ) : (
            <p className="note">Preparing AndroidManifest.xml…</p>
          )}
        </>
      )}

      {view === "pseudo" && (
        <>
          <div className="apk-explorer-meta">
            <span className="note">
              {pseudoGenerated
                ? `Optional heuristic pseudo-mapping · ${pseudoData?.totals?.classes ?? pseudoSummary.class_suggestions ?? 0} class, ${pseudoData?.totals?.methods ?? pseudoSummary.method_suggestions ?? 0} method, ${pseudoData?.totals?.fields ?? pseudoSummary.field_suggestions ?? 0} field suggestion(s)`
                : "Optional heuristic pseudo-mapping"}
            </span>
            {pseudoGenerated && <a className="secondary" href={sourceViewerUrl(review.id, "unmangled/report.md")} target="_blank" rel="noreferrer">Open report</a>}
          </div>
          <p className="note">Analyst-only navigation hints generated on demand from decompiled sources; not the original developer mapping, never used for findings or validation.</p>
          {!pseudoGenerated && (
            <div className="context-actions">
              <span className="note">Generate only when you need help guessing original names in obfuscated code.</span>
              <button type="button" className="secondary" disabled={pseudoGenerating} onClick={generatePseudoMapping}>
                {pseudoGenerating ? "Generating..." : "Generate pseudo-mapping"}
              </button>
            </div>
          )}
          {pseudoBusy && !pseudoData && <p className="note">Loading pseudo-mapping...</p>}
          {pseudoError && <div className="alert error">{pseudoError}</div>}
          {pseudoGenerated && pseudoData && (() => {
            const rows = pseudoData.mappings?.[pseudoKind] || [];
            const needle = pseudoQuery.trim().toLowerCase();
            const filteredRows = rows
              .filter((row) => !needle || `${row.original} ${row.suggested} ${row.evidence?.join(" ") || ""}`.toLowerCase().includes(needle))
              .slice(0, 1000);
            return (
              <>
                <div className="context-actions">
                  <select value={pseudoKind} onChange={(event) => { setPseudoKind(event.target.value); setSelectedMapping(null); }}>
                    <option value="classes">Classes ({pseudoData.totals?.classes || 0})</option>
                    <option value="methods">Methods ({pseudoData.totals?.methods || 0})</option>
                    <option value="fields">Fields ({pseudoData.totals?.fields || 0})</option>
                  </select>
                  <input
                    type="search"
                    className="apk-explorer-search"
                    placeholder="Filter by original, suggested name, or evidence..."
                    value={pseudoQuery}
                    onChange={(event) => setPseudoQuery(event.target.value)}
                    style={{ flex: 1, margin: 0 }}
                  />
                </div>
                <div className="apk-explorer-grid" style={{ marginTop: 10 }}>
                  <div className="apk-file-list">
                    {filteredRows.map((row, index) => (
                      <button
                        key={`${row.kind}:${row.original}:${row.file || ""}:${row.line || ""}:${index}`}
                        type="button"
                        className={selectedMapping?.original === row.original && selectedMapping?.suggested === row.suggested && selectedMapping?.file === row.file ? "active" : ""}
                        onClick={() => setSelectedMapping(row)}
                        title={row.original}
                      >
                        <span>{row.original} → {row.suggested}</span>
                        <small>{Number(row.confidence || 0).toFixed(2)}</small>
                      </button>
                    ))}
                    {!filteredRows.length && <p className="note">No matching entries.</p>}
                  </div>
                  <div className="apk-preview">
                    {!selectedMapping && <p className="note">Select an entry to inspect its confidence and evidence.</p>}
                    {selectedMapping && (
                      <div className="apk-dex-note">
                        <p className="context-text">
                          <strong>{selectedMapping.original}</strong> → <strong>{selectedMapping.suggested}</strong> · confidence {Number(selectedMapping.confidence || 0).toFixed(2)}
                          {selectedMapping.role ? ` · ${selectedMapping.role}` : ""}
                        </p>
                        {selectedMapping.file && (
                          <p className="note mono">{selectedMapping.file}{selectedMapping.line ? `:${selectedMapping.line}` : ""}</p>
                        )}
                        {selectedMapping.file && (
                          <div className="context-actions">
                            <button type="button" className="secondary" onClick={() => void openPseudoSource(selectedMapping)}>Open decompiled Java</button>
                          </div>
                        )}
                        {Array.isArray(selectedMapping.evidence) && selectedMapping.evidence.length > 0 && (
                          <ul className="apk-focus-list">
                            {selectedMapping.evidence.map((item, index) => <li key={index}>{item}</li>)}
                          </ul>
                        )}
                      </div>
                    )}
                  </div>
                </div>
              </>
            );
          })()}
        </>
      )}

      {view !== "manifest" && view !== "pseudo" && (
        <>
          <div className="apk-explorer-meta">
            <span className="note">
              {view === "apk"
                ? `${tree?.count || 0} entries${tree?.truncated ? " (truncated)" : ""}`
                : decoded[view]?.available
                  ? `${decoded[view].count} files from ${view === "java" ? "jadx" : "apktool"}${decoded[view].truncated ? " (truncated)" : ""}`
                  : (busy === view || decoded[view]?.preparing)
                    ? `Preparing ${view === "java" ? "Java" : "smali"} source...${decodeProgressText}`
                    : "Not decoded yet"}
            </span>
            {view !== "apk" && (
              <button
                type="button"
                className="secondary"
                disabled={Boolean(busy)}
                onClick={() => decode(view)}
              >
                {busy === view
                  ? "Decoding..."
                  : decoded[view]?.available
                    ? "Re-decode"
                    : view === "java" ? "Decompile with jadx" : "Decode smali with apktool"}
              </button>
            )}
          </div>

          {view !== "apk" && !decoded[view]?.available ? (
            <p className="context-text">
              {busy === view || decoded[view]?.preparing
                ? `Decompiling in the background${decodeProgressText}. This tab will populate automatically when it finishes.${view === "java" ? " Smali source is usually available sooner in the Smali tab." : ""}`
                : view === "java"
                  ? "Run jadx to browse the decompiled Java source. This can take a minute for large APKs."
                  : "Run apktool to browse smali and decoded resources. This can take a minute for large APKs."}
            </p>
          ) : (
            <>
              <input
                type="search"
                className="apk-explorer-search"
                placeholder="Filter by path..."
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
              <div className="apk-explorer-grid">
                <div className="apk-file-list">
                  <FileDirectoryTree
                    key={`apk-tree:${view}`}
                    entries={entries}
                    query={query}
                    matchesFile={matchesFile}
                    selectedPath={selectedPath}
                    onSelect={(entry) => openEntry(view === "apk" ? "apk" : view, entry)}
                    getPseudo={getFilePseudo}
                    emptyText="No matching files."
                  />
                </div>
                <div className="apk-preview">
                  {!selected && <p className="note">Select a file to preview it.</p>}
                  {selected && busy === "preview" && <p className="note">Loading...</p>}
                  {selected && busy !== "preview" && preview?.error && (
                    <div className="alert error">
                      <p>{preview.error}</p>
                      {selected.source === "apk" && (
                        <a className="secondary" href={apkFileUrl(review.id, selected.path, { download: true })}>Download</a>
                      )}
                    </div>
                  )}
                  {selected && busy !== "preview" && preview && !preview.error && preview.kind === "dex" && (
                    <div className="apk-dex-note">
                      <p className="context-text">
                        <strong>{selected.path}</strong> is Dalvik bytecode, not text. Read it as decompiled Java or smali disassembly.
                      </p>
                      <div className="context-actions">
                        <button type="button" className="secondary" onClick={() => openDecoded("java")}>Open Java</button>
                        <button type="button" className="secondary" onClick={() => openDecoded("smali", selected.path)}>Open Smali</button>
                        <a className="secondary" href={apkFileUrl(review.id, selected.path, { download: true })}>Download</a>
                      </div>
                    </div>
                  )}
                  {selected && busy !== "preview" && preview && !preview.error && preview.compiled && (
                    <div className="apk-dex-note">
                      <p className="context-text">
                        <strong>{selected.path}</strong> is compiled Android XML. Use the Manifest tab for the decoded manifest, or the Smali tab for decoded resources.
                      </p>
                      <div className="context-actions">
                        <button type="button" className="secondary" onClick={() => { setView("manifest"); setSelected(null); setPreview(null); setQuery(""); }}>Open Manifest</button>
                        <button type="button" className="secondary" onClick={() => openDecoded("smali")}>Open Smali</button>
                        <a className="secondary" href={apkFileUrl(review.id, selected.path, { download: true })}>Download</a>
                      </div>
                    </div>
                  )}
                  {selected && busy !== "preview" && preview && !preview.error && preview.text != null && (
                    <>
                      <div className="context-actions">
                        <span className="note mono">{selected.path}</span>
                        {selected.source === "apk" && (
                          <a className="secondary" href={apkFileUrl(review.id, selected.path, { download: true })}>Download</a>
                        )}
                      </div>
                      {selectedPseudo && (
                        <p className="note">
                          <strong>Heuristic pseudo-name:</strong> {selectedPseudo.suggested} ({Number(selectedPseudo.confidence || 0).toFixed(2)}) — inferred, not the original mapping.
                        </p>
                      )}
                      <pre className="apk-code">{preview.text}</pre>
                    </>
                  )}
                  {selected && busy !== "preview" && preview && !preview.error && preview.text == null && preview.kind === "image" && selected.source === "apk" && (
                    <img className="apk-image" src={apkFileUrl(review.id, selected.path)} alt={selected.path} />
                  )}
                  {selected && busy !== "preview" && preview && !preview.error && preview.text == null && preview.kind !== "image" && preview.kind !== "dex" && !preview.compiled && (
                    <div className="context-actions">
                      <span className="note">Binary file · {formatBytes(preview.size || 0)}</span>
                      {selected.source === "apk" && (
                        <a className="secondary" href={apkFileUrl(review.id, selected.path, { download: true })}>Download</a>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}

function statusLabel(status) {
  return String(status || "").replace(/_/g, " ");
}

function VaultMarked({ text }) {
  const value = String(text ?? "");
  if (!value.includes("[VAULT:")) return value;
  return splitVaultMarkers(value).map((part, index) => (
    part.marker ? <mark className="vault-marker" key={`vault-marker-${index}`}>{part.text}</mark> : part.text
  ));
}

function VaultMarkedPre({ text, className = "", title = undefined }) {
  return <pre className={className} title={title}><VaultMarked text={text} /></pre>;
}

function isSyntheticPoc(poc) {
  if (!poc || typeof poc !== "object") return false;
  if (poc.synthetic === true) return true;
  return poc.type === "manual"
    && String(poc.title || "").startsWith("Validate:")
    && (Array.isArray(poc.notes) ? poc.notes : []).some((note) => /no runner execution is offered/i.test(String(note || "")));
}

function scanTone(status) {
  return ({
    confirmed: "danger",
    completed: "success",
    running: "info",
    queued: "info",
    paused: "warn",
    failed: "danger",
    cancelled: "neutral",
    inconclusive: "warn",
    not_reproduced: "success",
    skipped: "neutral",
  })[status] || "neutral";
}

function ScanHero({ eyebrow, title, description, status, actions, children }) {
  return (
    <div className="scan-hero">
      <div className="scan-hero-copy">
        <div className="eyebrow">{eyebrow}</div>
        <div className="scan-hero-title">
          <h2>{title}</h2>
          {status && <Badge tone={scanTone(status)}>{statusLabel(status)}</Badge>}
        </div>
        {description && <p>{description}</p>}
        {children}
      </div>
      {actions && <div className="scan-hero-actions">{actions}</div>}
    </div>
  );
}

function ScanStats({ items = [] }) {
  return (
    <div className="scan-stats">
      {items.filter(Boolean).map((item, index) => (
        <div className={`scan-stat${item.tone ? ` ${item.tone}` : ""}`} key={`${item.label}-${index}`}>
          <span>{item.label}</span>
          <strong>{item.value}</strong>
          {item.hint && <small>{item.hint}</small>}
        </div>
      ))}
    </div>
  );
}

function CopyTextButton({ text, resolveText, label = "Copy", title = "Copy command" }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  async function copy() {
    const pending = Promise.resolve(resolveText ? resolveText() : text).then((value) => {
      if (value == null || value === "") throw new Error("Nothing to copy.");
      return String(value);
    });
    try {
      // The vault lookup is async. Start the clipboard write in this click so
      // the browser still treats it as the user gesture when the token arrives.
      if (typeof ClipboardItem === "function" && navigator.clipboard?.write) {
        const item = new ClipboardItem({
          "text/plain": pending.then((value) => new Blob([value], { type: "text/plain" })),
        });
        await navigator.clipboard.write([item]);
      } else {
        await navigator.clipboard.writeText(await pending);
      }
      setFailed(false);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch {
      setFailed(true);
      window.setTimeout(() => setFailed(false), 1600);
    }
  }
  if (!text && !resolveText) return null;
  return (
    <button type="button" className="secondary compact" title={title} onClick={copy}>
      {copied ? "Copied" : failed ? "Unavailable" : label}
    </button>
  );
}

const INJECTION_TRIGGER_PATTERNS = {
  xss: /HELIOSCAN_XSS/i,
  open_redirect: /example\.invalid\/redirect/i,
  traversal: /HELIOSCAN_TRAVERSAL|root:x:0:0|root:\*:0:0|SQLite format 3/i,
  sqli: /SQLiteException|no such table|no such column|unrecognized token|Row:\s*\d+|CREATE TABLE|sqlite_master|\bMatch:\s*(?:true|false)\b/i,
  ssrf: /upstream status:\s*[23]\d\d/i,
  graphql: /__schema|introspection/i,
  nosql: /MongoError|MongoServerError|NoSQL|\$(?:gt|regex|ne)\b/i,
  provider_exposure: /Row:\s*\d+|CREATE TABLE|sqlite_master/i,
  command_injection: /uid=\d+\(/i,
  log: /HELIOSCAN_LOG/i,
};

function evidenceContext(value, pattern, radius = 140) {
  const text = String(value || "");
  const match = text.match(pattern);
  if (!match || match.index == null) return text.slice(0, radius * 2);
  const start = Math.max(0, match.index - radius);
  const end = Math.min(text.length, match.index + match[0].length + radius);
  return `${start > 0 ? "…" : ""}${text.slice(start, end)}${end < text.length ? "…" : ""}`;
}

function decodeUiXml(value) {
  return String(value || "")
    .replace(/&#10;/g, "\n")
    .replace(/&#9;/g, "\t")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function observationTrigger(module, observation) {
  const commands = Array.isArray(module?.commands) ? module.commands : [];
  const text = (command) => `${command?.stdout || ""}\n${command?.stderr || ""}`;
  const commandText = (command) => (command?.argv?.length
    ? formatAdbCommand(command.argv, command.kind || "")
    : (command?.command || command?.label || ""));
  if (String(observation?.type || "").startsWith("component.helper")) {
    const helperPackage = observation.helper?.package_name || "helper APK";
    const operation = observation.operation || "probe";
    const component = observation.component?.name || "exported component";
    if (observation.proof_command && observation.output) {
      return {
        id: observation.command_id || null,
        label: `Helper APK ${operation} — ${component}`,
        command: observation.proof_command,
        output: observation.output,
      };
    }
    const lines = [];
    const page = observation.attacker_page?.result;
    if (page) {
      if (Array.isArray(page.methods) && page.methods.length) lines.push(`DocumentBridge methods: ${page.methods.join(", ")}`);
      if (page.token) lines.push(`DocumentBridge.getToken(): ${page.token}`);
      for (const file of Array.isArray(page.files) ? page.files : []) {
        if (file?.content) lines.push(`${file.path}:\n${String(file.content).slice(0, 1800)}`);
        else if (file?.error) lines.push(`${file.path}: ${file.error}`);
      }
    }
    const probe = observation.probe && typeof observation.probe === "object" ? observation.probe : {};
    if (observation.operation === "query_provider") {
      const rows = Number(probe.rows) || 0;
      const columns = Array.isArray(probe.columns) && probe.columns.length ? ` columns=${probe.columns.join(",")}` : "";
      lines.push(`rows=${rows}${columns}`);
      if (probe.excerpt) lines.push(String(probe.excerpt).slice(0, 1800));
    } else if (observation.operation === "call_provider") {
      if (probe.method) lines.push(`call(${probe.method}) ok=${probe.ok ?? true}`);
      if (probe.result) lines.push(`result: ${JSON.stringify(probe.result)}`);
      else if (probe.excerpt) lines.push(String(probe.excerpt).slice(0, 1800));
    } else if (observation.operation === "probe_service" || observation.operation === "bind_service") {
      const returned = (Array.isArray(probe.transactions) ? probe.transactions : []).filter(binderReplyReturnedData);
      if (returned.length) {
        for (const item of returned.slice(0, 3)) {
          const raw = String(item.reply_excerpt || "");
          const compact = raw.replace(/\./g, "").trim();
          const readable = compact.length >= 3 && /^[\x20-\x7E]+$/.test(compact) ? compact : raw;
          lines.push(`Binder transaction code=${item.code} reply_size=${item.reply_size}: ${readable}`);
        }
      } else if (probe.bound !== undefined) {
        lines.push(`bound=${probe.bound}`);
      }
    } else if (observation.effect?.type === "ui_output") {
      lines.push(String(observation.effect.excerpt || "").slice(0, 1800));
    } else if (observation.operation === "start_activity" && probe) {
      lines.push(`resolved=${probe.resolved_component || probe.component || component}`);
    }
    if (!lines.length && observation.exfil?.body) {
      lines.push(JSON.stringify(observation.exfil.body).slice(0, 2400));
    }
    if (!lines.length && observation.effect) {
      lines.push(JSON.stringify(observation.effect).slice(0, 1600));
    }
    if (!lines.length) lines.push(String(observation.reason || ""));
    if (observation.status && observation.status !== "confirmed") lines.unshift(`status=${observation.status}`);
    return {
      id: observation.command_id || null,
      label: `Helper APK ${operation} — ${component}`,
      command: `helper app ${helperPackage} (separate UID) → ${operation} → ${component}`,
      output: lines.join("\n").slice(0, 3600),
    };
  }
  if (observation?.kind === "sqli") {
    const uiPairs = [
      ["sqli-blind-true", "sqli-blind-false"],
      ["sqli-blind-hard-true", "sqli-blind-hard-false"],
    ];
    for (const [trueId, falseId] of uiPairs) {
      const trueCommand = commands.find((command) => new RegExp(`^injection:ui:\\d+:${trueId}:observe$`).test(String(command.id || "")));
      if (!trueCommand) continue;
      const prefix = String(trueCommand.id).replace(new RegExp(`${trueId}:observe$`), "");
      const falseCommand = commands.find((command) => command.id === `${prefix}${falseId}:observe`);
      if (!falseCommand) continue;
      const trueOutput = decodeUiXml(text(trueCommand));
      const falseOutput = decodeUiXml(text(falseCommand));
      // Skip rejected or failed payload pairs; they do not show a differential.
      if (!/\bMatch:\s*true\b/i.test(trueOutput) || !/\bMatch:\s*false\b/i.test(falseOutput)) continue;
      const trueType = commands.find((command) => command.id === `${prefix}${trueId}:type`);
      const trueSubmit = commands.find((command) => command.id === `${prefix}${trueId}:submit`);
      const falseType = commands.find((command) => command.id === `${prefix}${falseId}:type`);
      const falseSubmit = commands.find((command) => command.id === `${prefix}${falseId}:submit`);
      const truePayload = observation?.payload || "";
      const falsePayload = observation?.false_payload || "";
      return {
        id: trueCommand.id || null,
        label: "Boolean SQL injection differential",
        command: [
          truePayload ? `# TRUE: ${truePayload}` : "# TRUE",
          [trueType, trueSubmit, trueCommand].filter(Boolean).map(commandText).join("\n"),
          falsePayload ? `# FALSE: ${falsePayload}` : "# FALSE",
          [falseType, falseSubmit, falseCommand].filter(Boolean).map(commandText).join("\n"),
        ].join("\n"),
        output: [
          `TRUE · ${truePayload || trueCommand.label || trueCommand.id || "query"}\n${trueOutput}`,
          `FALSE · ${falsePayload || falseCommand.label || falseCommand.id || "query"}\n${falseOutput}`,
        ].join("\n\n").slice(0, 2400),
      };
    }
    const pairs = [
      [/:sqli-blind-or-true$/i, /:sqli-blind-or-false$/i],
      [/:sqli-blind-like-true$/i, /:sqli-blind-like-false$/i],
      [/:sqli-true$/i, /:sqli-false$/i],
    ];
    let trueCommand = null;
    let falseCommand = null;
    for (const [truePattern, falsePattern] of pairs) {
      const candidate = commands.find((command) => truePattern.test(String(command.id || ""))
        && /Row:\s*\d+/i.test(text(command)));
      const counterpart = commands.find((command) => falsePattern.test(String(command.id || "")));
      if (candidate && counterpart) {
        trueCommand = candidate;
        falseCommand = counterpart;
        break;
      }
    }
    if (trueCommand && falseCommand) {
      return {
        id: trueCommand.id || null,
        label: "Boolean SQL injection differential",
        command: `${commandText(trueCommand)}\n${commandText(falseCommand)}`,
        output: [
          `TRUE · ${trueCommand.label || trueCommand.id || "query"}\n${text(trueCommand)}`,
          `FALSE · ${falseCommand.label || falseCommand.id || "query"}\n${text(falseCommand)}`,
        ].join("\n\n").slice(0, 2400),
      };
    }
    if (observation?.trigger?.command) return observation.trigger;
    const rowCommand = commands.find((command) => /:sqli|static-/i.test(String(command.id || ""))
      && /Row:\s*\d+|SQLiteException|no such table|no such column/i.test(text(command)));
    if (rowCommand) {
      return {
        id: rowCommand.id || null,
        label: observation.title || "SQL injection",
        command: observation.proof?.code || commandText(rowCommand),
        output: text(rowCommand).slice(0, 2000),
      };
    }
  }
  if (observation?.kind === "xss" && observation?.trigger?.command) return observation.trigger;
  if (observation?.kind === "command_injection") {
    // The runner confirms command injection from the diagnostics output
    // TextView, which arrives inside a uiautomator hierarchy. Cite the actual
    // output text, not the whole XML, so the check shows what executed.
    const observeUi = commands.find((command) => /:observe-ui$/i.test(String(command.id || "")))
      || commands.find((command) => /<hierarchy|resource-id=\"/i.test(text(command)));
    const xml = text(observeUi);
    let shellOutput = null;
    for (const match of xml.matchAll(/text="([^"]*)"/g)) {
      const value = decodeUiXml(match[1]);
      if (/uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(value)) { shellOutput = value; break; }
    }
    if (shellOutput) {
      const start = commands.find((command) => /:command$/i.test(String(command.id || "")));
      const tap = commands.find((command) => /:tap$/i.test(String(command.id || "")));
      return {
        id: observeUi?.id || null,
        label: observation?.title || "Command injection",
        command: [start, tap, observeUi].filter(Boolean).map((command) => commandText(command)).join("\n"),
        output: `Shell output:\n${shellOutput.slice(0, 1600)}`,
      };
    }
    const shellCommand = commands.find((command) => /uid=\d+\([^)]*\)\s+gid=\d+\(/i.test(text(command))
      && !/<\?xml|<hierarchy|<node/i.test(text(command)));
    if (!shellCommand) return null;
    return {
      id: shellCommand.id || null,
      label: observation?.title || "Command injection",
      command: commandText(shellCommand),
      output: text(shellCommand).slice(0, 2000),
    };
  }
  if (observation?.kind === "xss") {
    const candidates = commands.filter((command) => /HELIOSCAN_XSS/.test(text(command)));
    const command = candidates.find((item) => /:observe|uiautomator|:logcat/i.test(String(item.id || ""))) || candidates[0];
    if (command) {
      return {
        id: command.id || null,
        label: observation.title || "XSS",
        command: commandText(command),
        output: evidenceContext(text(command), /HELIOSCAN_XSS/, 160),
      };
    }
  }
  if (observation?.trigger?.command) return observation.trigger;
  const pattern = INJECTION_TRIGGER_PATTERNS[observation?.kind];
  if (!pattern) return null;
  const matches = commands.filter((command) => pattern.test(text(command)));
  const command = matches.find((item) => item.phase === "observe" || /:observe|:dump|:logcat/i.test(String(item.id || ""))) || matches[0];
  if (!command) return null;
  const decoded = decodeUiXml(text(command));
  return {
    id: command.id || null,
    label: observation?.title || command.label || null,
    command: commandText(command),
    output: evidenceContext(decoded, pattern, 180),
  };
}

function ScanCommand({ command }) {
  const [copied, setCopied] = useState(false);
  const plainCommand = command?.argv?.length
    ? formatAdbCommand(command.argv, command.kind || "")
    : (command?.command || command?.label || "command");
  const commandText = `$ ${plainCommand}`;
  const output = [
    String(command?.stdout || "").trim(),
    command?.stderr ? `[stderr]\n${String(command.stderr).trim()}` : "",
  ].filter(Boolean).join("\n").trim();
  const impact = command?.impact || null;
  async function copy() {
    try {
      await navigator.clipboard.writeText(plainCommand);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1200);
    } catch { /* clipboard is optional */ }
  }
  return (
    <div className="scan-command">
      <div className="scan-command-head">
        <code>{commandText}</code>
        <div className="scan-command-actions">
          {impact && <span className={`scan-impact-chip ${impact.level}`}>{impact.label}</span>}
          <button type="button" className="ghost compact" onClick={copy} title="Copy command" aria-label="Copy command">{copied ? "Copied" : "Copy"}</button>
        </div>
      </div>
      {impact?.note && <p className="scan-command-impact">{impact.note}</p>}
      <VaultMarkedPre text={output || "(no output)"} />
    </div>
  );
}

function ScanCommandList({ commands = [], empty = "No command output captured." }) {
  if (!commands.length) return <p className="scan-empty">{empty}</p>;
  return <div className="scan-command-list">{commands.map((command, index) => <ScanCommand key={`${command.id || command.label || "cmd"}-${index}`} command={command} />)}</div>;
}

function DataDumpPanel({ dumps = [], vaultEntries = [] }) {
  const [values, setValues] = useState({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  if (!dumps.length) return null;
  const relevant = vaultEntries.filter((entry) => (
    entry.source === "android-injection"
    || (entry.metadata?.module === "injection" && (entry.metadata?.table || entry.kind === "database"))
  ));
  const totalRows = dumps.reduce((total, dump) => total + (Number(dump.row_count) || 0), 0);
  const databases = [...new Set(dumps.map((dump) => dump.database).filter(Boolean))];
  const tables = [...new Set(dumps.map((dump) => dump.table).filter(Boolean))];
  const hasPlaceholders = dumps.some((dump) => (dump.rows || []).some((row) => Object.values(row || {}).some((value) => /\[(?:REDACTED|VAULT)[^\]]*\]/i.test(String(value || "")))));
  const databaseArtifacts = vaultEntries.filter((entry) => {
    if (!entry.metadata?.artifact_path) return false;
    if (entry.kind !== "database" && !/\.db$/i.test(String(entry.label || ""))) return false;
    const devicePath = entry.metadata?.path || entry.metadata?.device_path;
    return dumps.some((dump) => (
      (dump.path && devicePath && dump.path === devicePath)
      || (dump.database && dump.database === entry.label)
    ));
  });

  async function revealAll() {
    if (!relevant.length) {
      setError("The extracted values are not in the Vault for this review.");
      return;
    }
    setBusy(true);
    setError("");
    const next = {};
    for (const entry of relevant) {
      try {
        const result = await revealVaultEntry(entry.id);
        if (result?.entry?.value != null) next[entry.id] = result.entry.value;
      } catch (revealError) {
        setError(revealError.message || "Could not reveal a vaulted value.");
      }
    }
    setValues((current) => ({ ...current, ...next }));
    setBusy(false);
  }

  function cellValue(dump, row, column, rowIndex) {
    const raw = row?.[column];
    if (!/\[(?:REDACTED|VAULT)[^\]]*\]/i.test(String(raw || ""))) return raw;
    const matches = relevant
      .filter((entry) => entry.metadata?.table === dump.table && entry.metadata?.column === column)
      .sort((a, b) => (Number(a.metadata?.row) || 0) - (Number(b.metadata?.row) || 0));
    const entry = matches[rowIndex];
    return entry && values[entry.id] != null ? values[entry.id] : raw;
  }

  return (
    <div className="scan-data">
      <div className="scan-data-head">
        <div>
          <h4>Extracted data</h4>
          <p>{totalRows} row{totalRows === 1 ? "" : "s"} from {tables.join(", ") || "application tables"}{databases.length ? ` · ${databases.join(", ")}` : ""}</p>
        </div>
        {hasPlaceholders && relevant.length > 0 ? (
          <button type="button" className="secondary compact" onClick={revealAll} disabled={busy}>
            {busy ? "Revealing…" : "Reveal values"}
          </button>
        ) : totalRows > 0 ? (
          <span className="scan-data-ready">Values extracted</span>
        ) : (
          <span className="scan-data-ready">No rows returned</span>
        )}
      </div>
      {error && <div className="alert error">{error}</div>}
      {databaseArtifacts.length > 0 && (
        <div className="scan-data-artifacts">
          {databaseArtifacts.map((entry) => (
            <a
              key={entry.id}
              className="secondary compact"
              href={`/api/vault/${encodeURIComponent(entry.id)}/download`}
              target="_blank"
              rel="noreferrer"
            >
              Download {entry.label || "database"}
            </a>
          ))}
        </div>
      )}
      {dumps.map((dump, dumpIndex) => {
        const columns = Array.isArray(dump.columns) && dump.columns.length
          ? dump.columns
          : [...new Set((dump.rows || []).flatMap((row) => Object.keys(row || {})))];
        return (
          <div className="scan-data-table" key={`${dump.authority}-${dump.table}-${dumpIndex}`}>
            <div className="scan-data-table-head">
              <strong>{dump.database ? `${dump.database} / ` : ""}{dump.table}</strong>
              <span>{dump.row_count || 0} row{Number(dump.row_count) === 1 ? "" : "s"}</span>
              {Array.isArray(dump.sensitive_columns) && dump.sensitive_columns.length > 0 && (
                <span className="scan-sensitive">sensitive: {dump.sensitive_columns.join(", ")}</span>
              )}
            </div>
            <div className="scan-data-scroll">
              <table className="scan-data-grid">
                <thead><tr>{columns.map((column) => <th key={column}>{column}</th>)}</tr></thead>
                <tbody>
                  {(dump.rows || []).map((row, rowIndex) => (
                    <tr key={`${dump.table}-${rowIndex}`}>
                      {columns.map((column) => <td key={column}>{String(cellValue(dump, row, column, rowIndex) ?? "—")}</td>)}
                    </tr>
                  ))}
                  {!(dump.rows || []).length && <tr><td colSpan={Math.max(1, columns.length)}>No rows were returned.</td></tr>}
                </tbody>
              </table>
            </div>
            {dump.command && (
              <details className="scan-data-command">
                <summary>Dump command</summary>
                <VaultMarkedPre text={`$ ${dump.command}${dump.output ? `\n${dump.output}` : ""}`} />
              </details>
            )}
          </div>
        );
      })}
    </div>
  );
}

function asText(value, fallback = "") {
  if (value === null || value === undefined) return fallback;
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try { return JSON.stringify(value); } catch { return fallback; }
}

function AndroidScanResults({ review, scan, running, elapsed, vaultEntries = [] }) {
  const [filter, setFilter] = useState("all");
  const [collapsed, setCollapsed] = useState(false);
  const [showAllCommands, setShowAllCommands] = useState(() => new Set());
  const modules = Array.isArray(scan?.modules) ? scan.modules : [];
  const expansion = useScanExpansion(modules, () => false);
  const counts = scan?.counts || {};
  const filters = [
    ["all", "All", modules.length],
    ["confirmed", "Confirmed", modules.filter((module) => module.status === "confirmed").length],
    ["inconclusive", "Inconclusive", modules.filter((module) => module.status === "inconclusive").length],
    ["not_reproduced", "Not reproduced", modules.filter((module) => module.status === "not_reproduced").length],
  ];
  const visible = filter === "all" ? modules : modules.filter((module) => module.status === filter);
  return (
    <div className="scan-results">
      <div className="scan-results-head">
        <div>
          <h3>Scan results</h3>
          {!running && <p>{modules.length} modules · {Math.round((scan?.duration_ms || 0) / 1000)}s</p>}
        </div>
        <div className="scan-results-controls">
          <div className="scan-filter-row">
            {filters.map(([id, label, count]) => (
              <button type="button" key={id} className={`scan-filter${filter === id ? " active" : ""}`} onClick={() => setFilter(id)}>
                {label}<span>{count}</span>
              </button>
            ))}
          </div>
          <div className="scan-expand-row">
            <button type="button" className="scan-filter" onClick={() => expansion.setAll(true)}>Expand all</button>
            <button type="button" className="scan-filter" onClick={() => expansion.setAll(false)}>Collapse all</button>
            <button type="button" className="scan-filter" onClick={() => setCollapsed((value) => !value)}>
              {collapsed ? "Show results" : "Hide results"}
            </button>
          </div>
        </div>
      </div>
      {collapsed && <p className="scan-results-collapsed note">Results hidden · {modules.length} module{modules.length === 1 ? "" : "s"}. Use “Show results” to expand.</p>}
      {!collapsed && <div className="scan-module-list">
        {visible.map((module) => {
          const rawCommands = Array.isArray(module.commands) ? module.commands : [];
          // Older IDOR runs stored HTTP replays only as observations. Synthesize
          // check-log probes so confirmed IDOR modules do not show "0 probes".
          const synthesizedIdorCommands = (!rawCommands.length && (module.base_id || module.id) === "idor")
            ? (Array.isArray(module.observations) ? module.observations : [])
              .filter((item) => item?.type === "api.idor_result")
              .flatMap((item, index) => {
                const method = String(item.method || "GET").toUpperCase();
                const rows = [{
                  id: `idor:replay:${index}:original`,
                  label: `IDOR baseline ${method} ${item.url || ""}`,
                  kind: "http",
                  command: `${method} ${item.url || ""}`,
                  exit_code: item.original_status ? 0 : 1,
                  stdout: `status=${item.original_status || 0}\nbytes=${item.original_bytes || 0}\n${item.original_excerpt || ""}`.trim(),
                  stderr: "",
                }];
                if (item.tampered_url) {
                  rows.push({
                    id: `idor:replay:${index}:tampered`,
                    label: `IDOR tampered ${method} ${item.tampered_url}`,
                    kind: "http",
                    command: `${method} ${item.tampered_url}`,
                    exit_code: item.tampered_status ? 0 : 1,
                    stdout: `status=${item.tampered_status || 0}\nbytes=${item.tampered_bytes || 0}\n${item.tampered_excerpt || ""}`.trim(),
                    stderr: item.error || "",
                  });
                }
                return rows;
              })
            : [];
          const commands = rawCommands.length ? rawCommands : synthesizedIdorCommands;
          const exchanges = Array.isArray(module.exchanges) ? module.exchanges : [];
          const networkModule = module.kind === "network" || module.id === "network" || module.base_id === "network";
          const trafficLog = formatNetworkExchanges(exchanges);
          const displayCommands = networkModule
            ? commands.filter((command) => (
              !command?.internal
              && !/network-unpin|ssl-unpinning/i.test(`${command?.id || ""} ${(command?.argv || []).join(" ")}`)
              && !(trafficLog && /^network-traffic$/i.test(String(command?.id || "")))
            ))
            : commands;
          const impact = assessAndroidModuleImpact(module, {
            apk: review?.partial?.apk || review?.apk || null,
            peers: modules,
            findings: Array.isArray(review?.document?.findings) ? review.document.findings : [],
          });
          const executed = displayCommands.filter((command) => command.exit_code !== null && command.exit_code !== undefined);
          const probeCount = executed.length + (networkModule && trafficLog ? 1 : 0);
          const dataDumps = Array.isArray(module.data_dumps) ? module.data_dumps : [];
          const proxyRequests = (module.observations || []).filter((observation) => observation.type === "proxy.request");
          const runtimeObservations = (module.observations || []).filter((observation) => observation.type !== "proxy.request" && observation.signal !== false);
          const impactEvidence = [];
          const seenEvidenceKinds = new Set();
          for (const observation of runtimeObservations) {
            const trigger = observationTrigger(module, observation);
            if (!trigger?.command || !trigger?.output) continue;
            const kind = String(observation.type || "").startsWith("component.helper")
              ? `${observation.type}:${observation.operation || ""}:${observation.component?.name || ""}`
              : (observation.kind || observation.type || "observation");
            if (seenEvidenceKinds.has(kind)) continue;
            seenEvidenceKinds.add(kind);
            impactEvidence.push({ observation, trigger });
            if (impactEvidence.length >= 4) break;
          }
          if (!impactEvidence.length) {
            for (const [id, info] of Object.entries(impact.commands || {})) {
              if (!["critical", "high", "medium"].includes(info?.level)) continue;
              const command = commands.find((item) => item.id === id);
              if (!command) continue;
              const outputText = `${command.stdout || ""}\n${command.stderr || ""}`.trim();
              impactEvidence.push({
                observation: null,
                trigger: {
                  command: command.argv?.length ? formatAdbCommand(command.argv, command.kind || "") : (command.command || command.label || ""),
                  output: outputText.slice(0, 1600),
                },
                effect: info.note || "",
              });
            }
          }
          const allEvidenceCommands = [...commands]
            .filter((command) => {
              if (command?.internal) return false;
              if (/network-unpin/i.test(String(command.id || ""))) return false;
              if (/:(?:prepare|relaunch)$/i.test(String(command.id || ""))) return false;
              if (String(command.id || "").startsWith("injection:ui:") && !/(?:submit|observe|type)$/i.test(String(command.id || ""))) return false;
              return Boolean(`${command.stdout || ""}${command.stderr || ""}`.trim()) || command.phase === "payload";
            })
            .sort((a, b) => {
              const score = (command) => (impact.commands?.[command.id] ? -1 : /injection:dump:/i.test(String(command.id || "")) ? 0 : /:schema/i.test(String(command.id || "")) ? 1 : /:(?:baseline|sqli-true|sqli-false|sqli-quote)$/i.test(String(command.id || "")) ? 2 : 3);
              return score(a) - score(b);
            });
          const settled = !["queued", "running"].includes(module.status);
          const liveCommands = commands
            .filter((command) => !command.internal && (command.stdout || command.stderr || command.exit_code !== null && command.exit_code !== undefined));
          const liveOutput = liveCommands.map((command) => {
            const argv = Array.isArray(command.argv)
              ? formatAdbCommand(command.argv, command.kind || "")
              : (command.command || command.label || command.id || "probe");
            const output = `${command.stdout || ""}${command.stderr ? `\n${command.stderr}` : ""}`.trim();
            return `$ ${argv}${output ? `\n${output}` : ""}`;
          }).join("\n\n");
          const currentCommand = Array.isArray(module.live?.current?.argv) && module.live.current.argv.length
            ? formatAdbCommand(module.live.current.argv, module.kind || "")
            : (module.live?.current?.label || "");
          const liveText = `${currentCommand ? `$ ${currentCommand}\n…` : ""}${liveOutput ? `${currentCommand ? "\n\n" : ""}${liveOutput}` : ""}`;
          // The check log is the execution record. Internal harness commands
          // (for example Frida SSL-unpinning setup) are hidden from the network
          // module log; the captured HTTP exchanges are the evidence that matters.
          const checkLogCommands = displayCommands;
          const commandLog = checkLogCommands.map((command) => {
            const argv = Array.isArray(command.argv)
              ? formatAdbCommand(command.argv, command.kind || "")
              : (command.command || command.label || command.id || "probe");
            const output = `${command.stdout || ""}${command.stderr ? `\n${command.stderr}` : ""}`.trim();
            return `$ ${argv}${output ? `\n${output}` : ""}`;
          }).join("\n\n");
          const checkLogText = [trafficLog, commandLog].filter(Boolean).join("\n\n");
          const checkLogCount = checkLogCommands.length + (trafficLog ? 1 : 0);
          const showAll = showAllCommands.has(module.id);
          const evidenceCommands = showAll ? allEvidenceCommands : allEvidenceCommands.slice(0, 14);
          const evidenceLabel = allEvidenceCommands.length > 14 && !showAll
            ? `14 of ${allEvidenceCommands.length}`
            : String(allEvidenceCommands.length);
          const toggleAllCommands = () => {
            setShowAllCommands((current) => {
              const next = new Set(current);
              if (next.has(module.id)) next.delete(module.id);
              else next.add(module.id);
              return next;
            });
          };
          return (
            <details
              className={`scan-module${module.status === "confirmed" ? " confirmed" : ""}`}
              key={module.id}
              open={expansion.isOpen(module.id)}
              onToggle={(event) => expansion.setItem(module.id, event.currentTarget.open)}
            >
              <summary>
                <span className={`scan-module-dot ${scanTone(module.status)}`} />
                <span className="scan-module-title">
                  <strong>{module.label || module.id}</strong>
                  <small>
                    {module.status === "running"
                      ? (module.live?.current?.label || "Running probes…")
                      : `${probeCount} probe${probeCount === 1 ? "" : "s"}`}
                    {module.coverage?.status === "not_exercised" ? " · not exercised" : ""}
                    {module.coverage?.status === "blocked" ? " · blocked" : ""}
                    {module.coverage?.status === "not_applicable" ? " · not applicable" : ""}
                    {module.coverage?.status === "informational" ? " · inventory" : ""}
                    {dataDumps.length ? ` · ${dataDumps.reduce((total, dump) => total + (Number(dump.row_count) || 0), 0)} extracted rows` : ""}
                  </small>
                </span>
                <Badge tone={scanTone(module.status)}>{statusLabel(module.status)}</Badge>
                {settled
                  ? <span className={`scan-impact-badge ${impact.level}`}>Impact: {impact.label}</span>
                  : <span className="scan-impact-badge pending">Impact: pending</span>}
              </summary>
              <div className="scan-module-body">
                {module.status === "running" && (
                  <div className="scan-live-log">
                    <div className="scan-live-head">
                      <span className="android-spinner" aria-hidden="true" />
                      <strong>{currentCommand || module.live?.current?.label || "Starting probes…"}</strong>
                      <span>{executed.length} probe{executed.length === 1 ? "" : "s"} run</span>
                    </div>
                    <VaultMarkedPre text={liveText || "Waiting for the first command…"} />
                  </div>
                )}
                {settled && (
                  <details className="scan-evidence scan-check-log" open={networkModule && module.status === "confirmed"}>
                    <summary>Check log <span>{checkLogCount}</span></summary>
                    <div className="scan-live-log">
                      <VaultMarkedPre text={checkLogText || "No command output captured."} />
                    </div>
                  </details>
                )}
                {settled && impact.evaluated !== false && (
                  <div className={`scan-impact-card ${impact.level}`}>
                    <div className="scan-impact-head">
                      <strong>Impact: {impact.label}</strong>
                      {impact.boundary && <span>{impact.boundary}</span>}
                    </div>
                    <p>{impact.summary}</p>
                    {impact.effect && <span className="scan-impact-effect">Effect: {impact.effect}</span>}
                    {impactEvidence.map(({ observation, trigger }, proofIndex) => (
                      <div className="scan-impact-proof" key={`impact-proof-${proofIndex}`}>
                        <p><span>Evidence</span> {trigger.label || observation?.title || observation?.kind || "runtime"}{observation?.field ? ` · input: ${observation.field}` : ""}</p>
                        <p><span>Confirmed by</span> <code>{trigger.command}</code></p>
                        <VaultMarkedPre text={trigger.output} />
                      </div>
                    ))}
                  </div>
                )}
                {module.screenshot_path && (
                  <figure className="scan-screenshot">
                    <img
                      loading="lazy"
                      alt="Captured unprotected screen"
                      src={`/api/reviews/${encodeURIComponent(review.id)}/android-evidence/${encodeURIComponent(String(module.screenshot_path).split("/").pop())}`}
                    />
                    <figcaption>Captured screen · {module.screenshot_path}</figcaption>
                  </figure>
                )}
                {module.reason && <p className="scan-module-reason">{module.reason}</p>}
                {dataDumps.length > 0 && <DataDumpPanel dumps={dataDumps} vaultEntries={vaultEntries} />}
                {settled && evidenceCommands.length > 0 && (
                  <details className="scan-evidence" open={false}>
                    <summary>Command output <span>{evidenceLabel}</span></summary>
                    <ScanCommandList commands={evidenceCommands.map((command) => ({
                      ...command,
                      impact: command.impact || impact.commands?.[command.id] || null,
                    }))} />
                    {allEvidenceCommands.length > 14 && (
                      <div className="scan-evidence-more">
                        <button type="button" className="secondary compact" onClick={toggleAllCommands}>
                          {showAll ? "Show fewer" : `Show all ${allEvidenceCommands.length}`}
                        </button>
                      </div>
                    )}
                  </details>
                )}
                {proxyRequests.length > 0 && (
                  <details className="scan-evidence">
                    <summary>Captured proxy requests <span>{proxyRequests.length}</span></summary>
                    <div className="scan-proxy-list">
                      {proxyRequests.map((request, index) => (
                        <div className="scan-proxy" key={`${request.method}-${request.url}-${index}`}>
                          <strong>{request.method} {request.url}</strong>
                          <span>Status {request.status || "—"}{request.has_cookies ? " · cookies" : ""}{request.has_authorization ? " · authorization" : ""}</span>
                          {Array.isArray(request.inputs) && request.inputs.length > 0 && <span>Inputs: {request.inputs.join(", ")}</span>}
                          {Array.isArray(request.sensitive) && request.sensitive.length > 0 && <span>Sensitive: {request.sensitive.join(", ")}</span>}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
                {runtimeObservations.length > 0 && (
                  <details className="scan-evidence">
                    <summary>Runtime evidence <span>{runtimeObservations.length}</span></summary>
                    <div className="scan-observations">
                      {runtimeObservations.map((observation, index) => {
                        const trigger = observationTrigger(module, observation);
                        return (
                        <div className={`scan-observation${observation.status === "confirmed" ? " confirmed" : ""}`} key={`${observation.kind || "obs"}-${index}`}>
                          <div className="scan-observation-head">
                            <strong>{asText(observation.kind || observation.type, "observation")}</strong>
                            <Badge tone={scanTone(observation.status)}>{asText(observation.status, "observed")}</Badge>
                          </div>
                          {observation.reason && <p>{asText(observation.reason)}</p>}
                          {observation.field && <p><span>Input</span> <code>{asText(observation.field)}</code></p>}
                          {observation.payload && <p><span>Payload</span> <code>{asText(observation.payload)}</code></p>}
                          {observation.server_ip && (
                            <p>
                              <span>Server</span> <code>{asText(observation.server_ip)}</code>
                              {[observation.server_geo?.city, observation.server_geo?.region, observation.server_geo?.country].filter(Boolean).length
                                ? ` · ${[observation.server_geo?.city, observation.server_geo?.region, observation.server_geo?.country].filter(Boolean).join(", ")}`
                                : ""}
                            </p>
                          )}
                          {observation.server_geo && (observation.server_geo.org || observation.server_geo.isp || observation.server_geo.asn) && (
                            <p><span>Network</span> {[observation.server_geo.org || observation.server_geo.isp, observation.server_geo.asn].filter(Boolean).join(" · ")}</p>
                          )}
                          {observation.server_geo?.latitude != null && observation.server_geo?.longitude != null && (
                            <p><span>Coordinates</span> {observation.server_geo.latitude}, {observation.server_geo.longitude}{observation.server_geo.timezone ? ` · ${observation.server_geo.timezone}` : ""}</p>
                          )}
                          {trigger?.command && (
                            <div className="scan-observation-trigger">
                              <p><span>Proof command</span> <code>{trigger.command}</code></p>
                              <p><span>Matched output</span></p>
                              <VaultMarkedPre text={trigger.output || "(no matching output captured)"} />
                            </div>
                          )}
                          {observation.screenshot && (
                            <img className="scan-observation-shot" src={observation.screenshot} alt={`${observation.kind || "Runtime"} evidence`} />
                          )}
                          {observation.commands?.length > 0 && (
                            <details className="scan-observation-replay" open={!trigger}>
                              <summary>Replay command</summary>
                              <ScanCommandList commands={observation.commands.map((item, commandIndex) => ({ ...item, id: `${index}-${commandIndex}` }))} />
                            </details>
                          )}
                          <details className="scan-observation-raw">
                            <summary>Raw evidence</summary>
                            <VaultMarkedPre text={JSON.stringify(observation, null, 2)} />
                          </details>
                        </div>
                        );
                      })}
                    </div>
                  </details>
                )}
                {module.static_hints && (
                  <details className="scan-evidence">
                    <summary>Static-guided targets</summary>
                    <div className="scan-hints">
                      {(module.static_hints.providers || []).map((hint, index) => (
                        <div key={`provider-${index}`}>
                          <strong>Provider</strong> <code>{hint.authority}</code>
                          {Array.isArray(hint.paths) && hint.paths.length ? ` · /${hint.paths.join(", /")}` : ""}
                          {Array.isArray(hint.sql) && hint.sql[0] ? ` · ${hint.sql[0].table}(${(hint.sql[0].columns || []).join(", ")})` : ""}
                        </div>
                      ))}
                      {(module.static_hints.deep_links || []).map((hint, index) => (
                        <div key={`deeplink-${index}`}>
                          <strong>Deep link</strong> {hint.activity}
                          {hint.params?.length ? ` · ${hint.params.join(", ")}` : ""}
                          {hint.sinks?.length ? ` · ${hint.sinks.join(", ")}` : ""}
                        </div>
                      ))}
                      {(module.static_hints.ui || []).map((hint, index) => (
                        <div key={`ui-${index}`}><strong>Input</strong> {hint.activity}{hint.fields?.length ? ` · ${hint.fields.join(", ")}` : ""}</div>
                      ))}
                    </div>
                  </details>
                )}
              </div>
            </details>
          );
        })}
        {!visible.length && <p className="scan-empty">No modules match this filter.</p>}
      </div>}
    </div>
  );
}

function helperResultSummary(result, probe) {
  if (!probe) return `${statusLabel(result.status)}: ${result.reason}`;
  if (probe.operation === "open_provider_file") {
    if (probe.read) {
      return `Confirmed: read ${Number(probe.bytes) || 0} bytes from the exported provider. Raw content is hidden below because it may be encrypted or binary.`;
    }
    return `Not read: ${probe.error || result.reason}`;
  }
  if (probe.operation === "query_provider") {
    const columns = Array.isArray(probe.columns) ? probe.columns.join(", ") : "";
    return `Confirmed: ${Number(probe.rows) || 0} row(s) returned${columns ? ` (${columns})` : ""}.`;
  }
  if (probe.operation === "call_provider") {
    const value = probe.result || {};
    const state = value.ok === false ? "returned an error" : "succeeded";
    return `Confirmed: provider call ${state}${value.balance != null ? `; balance ${value.balance}` : ""}${value.flag ? `; flag ${value.flag}` : ""}.`;
  }
  return `${statusLabel(result.status)}: ${result.reason}`;
}

function AndroidScanPanel({ review, onRun, onControl, canControlRunner = false, onOpenDevice = null }) {
  const scan = review.android_scan || null;
  const running = scan?.status === "running";
  const modules = Array.isArray(scan?.modules) ? scan.modules : [];
  const counts = scan?.counts || {};
  const [initialScanConfig] = useState(() => readAndroidScanConfig(review.id, ANDROID_SCAN_CONFIG_OPTIONS));
  const previousModuleIds = (scan?.modules || [])
    // A review with no saved browser configuration still falls back to the
    // modules it last ran, but never auto-selects credentialed access.
    .filter((module) => module.status && module.kind !== "skip" && module.id !== "login")
    .map((module) => module.id);
  const [selected, setSelected] = useState(() => {
    if (initialScanConfig && Array.isArray(initialScanConfig.modules)) {
      const known = new Set(ANDROID_SCAN_MODULES.map((module) => module.id));
      return new Set(initialScanConfig.modules.filter((id) => known.has(id)));
    }
    return new Set(previousModuleIds.length ? previousModuleIds : ANDROID_SCAN_MODULES.filter((module) => module.default).map((module) => module.id));
  });
  const [allowStateChanging, setAllowStateChanging] = useState(() => (
    typeof initialScanConfig?.allow_state_changing === "boolean"
      ? initialScanConfig.allow_state_changing
      : Boolean(scan?.allow_state_changing)
  ));
  const [deepUiDiscovery, setDeepUiDiscovery] = useState(() => (
    typeof initialScanConfig?.deep_ui_discovery === "boolean"
      ? initialScanConfig.deep_ui_discovery
      : Boolean(scan?.deep_ui_discovery)
  ));
  const [deviceMode, setDeviceMode] = useState(() => {
    if (["external", "playstore", "emulator"].includes(initialScanConfig?.device_mode)) return initialScanConfig.device_mode;
    if (["external", "playstore", "emulator"].includes(scan?.device_mode)) return scan.device_mode;
    return "emulator";
  });
  const [apiLevel, setApiLevel] = useState(() => (
    ANDROID_API_LEVELS.includes(initialScanConfig?.api_level)
      ? initialScanConfig.api_level
      : reviewAndroidApiLevel(review, 34)
  ));
  const [apiTouched, setApiTouched] = useState(() => Boolean(initialScanConfig?.api_level));
  const [busy, setBusy] = useState(false);
  const [approvalBusy, setApprovalBusy] = useState(false);
  const [error, setError] = useState("");
  const [elapsed, setElapsed] = useState(0);
  const [plan, setPlan] = useState(null);
  const [touched, setTouched] = useState(() => Boolean(initialScanConfig || previousModuleIds.length));
  const [showConfig, setShowConfig] = useState(!scan);
  const [storedCredentials, setStoredCredentials] = useState([]);
  const [credentialsLoaded, setCredentialsLoaded] = useState(false);
  const [credentialUsername, setCredentialUsername] = useState("");
  const [checkedAccountIds, setCheckedAccountIds] = useState(() => (
    Array.isArray(initialScanConfig?.credential_account_ids)
      ? initialScanConfig.credential_account_ids.slice(0, 2)
      : []
  ));
  const [editingAccountId, setEditingAccountId] = useState("");
  const [credentialLabel, setCredentialLabel] = useState("");
  const [credentialForm, setCredentialForm] = useState({ username: "", password: "", otp: "", login_steps: "" });
  const [credentialBusy, setCredentialBusy] = useState(false);
  const [credentialRevealBusy, setCredentialRevealBusy] = useState(false);
  const [credentialNotice, setCredentialNotice] = useState("");
  const [helpers, setHelpers] = useState([]);
  const [selectedHelperIds, setSelectedHelperIds] = useState(new Set());
  const [vaultEntries, setVaultEntries] = useState([]);
  const externalDevice = (plan?.device_modes || []).find((mode) => mode.id === "external");
  const blockedReason = plan?.external_device_required && !externalDevice?.available ? plan.emulator_reason : "";
  const uniqueDataRows = (() => {
    const seen = new Set();
    let total = 0;
    for (const module of modules) {
      for (const dump of module.data_dumps || []) {
        const rows = Array.isArray(dump.rows) ? dump.rows : [];
        if (!rows.length) {
          total += Number(dump.row_count) || 0;
          continue;
        }
        for (const row of rows) {
          const identity = Object.keys(row || {}).sort()
            .map((column) => `${column}=${String(row[column] ?? "")}`)
            .join("\u0001");
          const key = `${dump.table || ""}|${identity}`;
          if (seen.has(key)) continue;
          seen.add(key);
          total += 1;
        }
      }
    }
    return total;
  })();

  async function decideApproval(approved) {
    const pending = scan?.pending_approval;
    if (!pending || approvalBusy) return;
    setApprovalBusy(true);
    setError("");
    try {
      await approveAndroidScan(review.id, { module_id: pending.module_id, approved });
      await onControl(review.id, "resume", { allow_state_changing: Boolean(scan?.allow_state_changing) });
    } catch (approvalError) {
      setError(approvalError.message || "Could not record the approval.");
    } finally {
      setApprovalBusy(false);
    }
  }

  useEffect(() => {
    let active = true;
    getVault({ reviewId: review.id })
      .then((data) => { if (active) setVaultEntries(Array.isArray(data?.entries) ? data.entries : []); })
      .catch(() => { /* vault is optional */ });
    return () => { active = false; };
  }, [review.id, scan?.completed_at]);
  useEffect(() => {
    const gate = scan?.gate;
    if (!gate || (!gate.reason && !gate.bypassed)) return;
    const library = gate.library ? String(gate.library).split("/").pop() : "native license gate";
    if (gate.bypassed) {
      pushNotification({
        level: "info",
        title: "Android startup gate bypassed",
        message: `${library} was bypassed with a Frida hook so the app-UI modules could run.`,
        detail: [
          gate.detail || "",
          "Bypass: a Frida startup hook returned a licensed value for the native check before MainActivity.onCreate completed.",
        ].filter(Boolean).join("\n\n"),
        key: `android-gate-bypassed:${review.id}:${gate.library || "gate"}`,
        ...reviewNotificationContext(review),
        actionLabel: "Open Android scanning",
        tab: "android-scan",
      });
    } else if (gate.reason) {
      const integrityGate = gate.type === "play_integrity";
      pushNotification({
        level: "warn",
        title: integrityGate ? "Play Integrity / App Check blocked credentialed access" : "Android startup gate blocked the app UI",
        message: integrityGate
          ? "Login-dependent modules were skipped; this is a server-enforced gate, not invalid credentials."
          : "Startup license gate blocked the app UI.",
        detail: String(gate.reason),
        key: `android-gate-blocked:${review.id}:${gate.library || "gate"}`,
        ...reviewNotificationContext(review),
        actionLabel: "Open Android scanning",
        tab: "android-scan",
      });
    }
  }, [review.id, scan?.gate?.bypassed, scan?.gate?.reason, scan?.gate?.library]);

  useEffect(() => {
    if (!error) return;
    pushNotification({
      level: "error",
      title: "Android scan",
      message: error,
      key: `android-scan-panel:${review.id}:${error}`,
    });
  }, [review.id, error]);

  useEffect(() => {
    const message = scan?.error;
    if (!message || /interrupted by a service restart/i.test(message)) return;
    pushNotification({
      level: "error",
      title: "Android scan",
      message,
      key: `android-scan-panel-status:${review.id}:${message}`,
    });
  }, [review.id, scan?.error]);
  const [helperForm, setHelperForm] = useState({
    operation: "permission",
    target_package: "",
    target_component: "",
    permission: "",
    action: "",
    data: "",
    extras: "",
  });
  const [helperBusy, setHelperBusy] = useState(false);
  const [helperNotice, setHelperNotice] = useState("");
  const [helperProbe, setHelperProbe] = useState(null);
  const [helperRaw, setHelperRaw] = useState("");

  useEffect(() => {
    if (running) setShowConfig(false);
  }, [running]);

  useEffect(() => {
    let active = true;
    listAndroidHelpers(review.id)
      .then((next) => { if (active) setHelpers(next.helpers || []); })
      .catch(() => {});
    return () => { active = false; };
  }, [review.id]);

  useEffect(() => {
    const packageName = plan?.package || review?.partial?.apk?.package || review?.apk?.package || "";
    if (!packageName) return;
    setHelperForm((current) => (current.target_package ? current : { ...current, target_package: packageName }));
  }, [plan?.package, review?.partial?.apk?.package, review?.apk?.package]);

  useEffect(() => {
    let active = true;
    getAndroidScanPlan(review.id)
      .then((next) => { if (active) setPlan(next); })
      .catch(() => {});
    getAndroidScanCredentials(review.id)
      .then((next) => {
        if (!active) return;
        const accounts = Array.isArray(next.accounts) ? next.accounts : [];
        setStoredCredentials(accounts);
        const savedAccountIds = Array.isArray(initialScanConfig?.credential_account_ids)
          ? initialScanConfig.credential_account_ids.filter((id) => accounts.some((account) => account.id === id))
          : null;
        const primary = next.selected_account_id
          || accounts.find((account) => account.username && account.has_password)?.id
          || accounts[0]?.id
          || "";
        const checked = savedAccountIds || [primary, next.secondary_account_id].filter(Boolean);
        const normalized = [...new Set(checked)].slice(0, 2);
        setCheckedAccountIds(normalized);
        const primaryId = normalized[0] || primary;
        setCredentialUsername(accounts.find((account) => account.id === primaryId)?.username || "");
        setCredentialsLoaded(true);
      })
      .catch(() => {});
    return () => { active = false; };
  }, [review.id]);

  useEffect(() => {
    if (!review.id) return;
    writeAndroidScanConfig(review.id, {
      modules: [...selected],
      allow_state_changing: Boolean(allowStateChanging),
      deep_ui_discovery: Boolean(deepUiDiscovery),
      device_mode: deviceMode,
      api_level: apiLevel,
      ...(credentialsLoaded ? { credential_account_ids: checkedAccountIds } : {}),
    }, ANDROID_SCAN_CONFIG_OPTIONS);
  }, [review.id, selected, allowStateChanging, deepUiDiscovery, deviceMode, apiLevel, checkedAccountIds, credentialsLoaded]);

  useEffect(() => {
    if (!plan?.triage || touched) return;
    const applicable = new Set((plan.triage.applicableModules || []).filter((id) => ANDROID_SCAN_MODULES.some((module) => module.id === id && module.available)));
    setSelected(applicable);
  }, [plan, touched]);

  useEffect(() => {
    // Once the user picks a device, never overwrite it from the previous run.
    if (touched) return;
    if (plan?.external_device_required) {
      setDeviceMode("external");
      return;
    }
    // A review that already ran keeps the device it used. The plan default is
    // only a default for a new review; otherwise an external scan silently
    // reverts to the runner emulator on resume or page reload.
    const recorded = scan?.device_mode;
    if (["external", "playstore", "emulator"].includes(recorded)) {
      setDeviceMode(recorded);
      return;
    }
    if (plan?.default_device_mode) setDeviceMode(plan.default_device_mode);
  }, [scan?.device_mode, plan?.default_device_mode, plan?.external_device_required, touched]);

  useEffect(() => {
    if (!scan?.api_level) return;
    const next = Number(scan.api_level);
    setApiLevel(next);
    writeAndroidApiLevel(review.id, next);
  }, [scan?.api_level, review.id]);

  useEffect(() => {
    if (apiTouched || !plan?.recommended_api_level) return;
    // A recorded scan level is the level this review actually used. The
    // recommended level is only a default for reviews that have never run.
    if (scan?.api_level) return;
    const next = Number(plan.recommended_api_level);
    if (!ANDROID_API_LEVELS.includes(next)) return;
    setApiLevel(next);
  }, [plan?.recommended_api_level, apiTouched, review.id, scan?.api_level]);

  useEffect(() => {
    if (touched) return;
    const next = scan?.device_mode;
    if (["external", "playstore", "emulator"].includes(next)) {
      setDeviceMode((current) => (current === next ? current : next));
    }
  }, [scan?.device_mode, touched]);

  function changeDeviceMode(next) {
    setTouched(true);
    setDeviceMode(next);
    if (next === "playstore") {
      setApiLevel(34);
      writeAndroidApiLevel(review.id, 34);
    }
    if (next === "playstore") {
      // Play Store images cannot be rooted, so Frida/Objection modules would
      // only produce skipped results. External devices are allowed because
      // they may already be rooted.
      setSelected((current) => {
        const filtered = new Set(current);
        for (const id of ANDROID_INSTRUMENTATION_MODULES) filtered.delete(id);
        return filtered;
      });
    }
  }

  useEffect(() => {
    if (!running) {
      setElapsed(0);
      return undefined;
    }
    const started = scan?.started_at ? new Date(scan.started_at).getTime() : Date.now();
    const tick = () => setElapsed(Math.max(0, Math.round((Date.now() - started) / 1000)));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [running, scan?.started_at]);

  function toggle(id) {
    setTouched(true);
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const moduleSelectable = (module) => {
    const triageModule = plan?.triage?.modules?.[module.id];
    const applicable = triageModule ? triageModule.applicable : module.available;
    const needsInstrumentation = ANDROID_INSTRUMENTATION_MODULES.has(module.id) || /Frida|Objection/i.test(module.requires || "");
    // Play Store images are not rootable. External devices may be rooted, so
    // let the operator select instrumentation modules; the runner honestly
    // reports them unavailable when the device cannot be rooted.
    const modeBlocked = needsInstrumentation && deviceMode === "playstore";
    return Boolean(module.available && applicable && !modeBlocked);
  };
  const selectableModuleIds = ANDROID_SCAN_MODULES.filter(moduleSelectable).map((module) => module.id);
  const selectableSet = new Set(selectableModuleIds);
  const selectedCount = [...selected].filter((id) => selectableSet.has(id)).length;

  function selectAllModules() {
    setTouched(true);
    setSelected(new Set(selectableModuleIds));
  }

  function deselectAllModules() {
    setTouched(true);
    setSelected(new Set());
  }

  function toggleCredentialAccount(accountId) {
    setCheckedAccountIds((current) => {
      if (current.includes(accountId)) return current.filter((id) => id !== accountId);
      if (current.length >= 2) {
        setCredentialNotice("Only two accounts are used per scan: the primary and the secondary (IDOR) account.");
        return current;
      }
      return [...current, accountId];
    });
  }

  function newCredentialAccount() {
    const id = `acct-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
    setEditingAccountId(id);
    setCredentialLabel("");
    setCredentialForm({ username: "", password: "", otp: "", login_steps: "" });
    setCredentialNotice("New account. Fill the fields and save.");
  }

  function editCredentialAccount(account) {
    setEditingAccountId(account.id);
    setCredentialLabel(account.label || "");
    setCredentialForm({ username: account.username || "", password: "", otp: "", login_steps: "" });
    setCredentialNotice(`Editing ${account.username || account.label || account.id}. Leave the password blank to keep the stored one.`);
  }

  async function deleteCredentialAccount(accountId) {
    if (!accountId || !window.confirm("Delete this stored account and its secrets?")) return;
    setCredentialBusy(true);
    try {
      await deleteAndroidScanCredentialAccount(review.id, accountId);
      const next = await getAndroidScanCredentials(review.id);
      const accounts = Array.isArray(next.accounts) ? next.accounts : [];
      setStoredCredentials(accounts);
      setCheckedAccountIds((current) => current.filter((id) => id !== accountId));
      if (editingAccountId === accountId) {
        setEditingAccountId("");
        setCredentialForm({ username: "", password: "", otp: "", login_steps: "" });
      }
      setCredentialNotice("Stored account deleted.");
    } catch (deleteError) {
      setCredentialNotice(deleteError.message || "Could not delete the stored account.");
    } finally {
      setCredentialBusy(false);
    }
  }

  async function saveCredentials() {
    setCredentialBusy(true);
    setCredentialNotice("");
    const submitted = Object.entries(credentialForm)
      .filter(([, value]) => String(value || "").trim().length > 0)
      .map(([kind]) => kind);
    try {
      const accountId = editingAccountId || `acct-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
      const result = await saveAndroidScanCredentials(review.id, {
        ...credentialForm,
        account_id: accountId,
        account_label: credentialLabel,
      });
      setCredentialForm({ username: "", password: "", otp: "", login_steps: "" });
      // Refresh both the stored list and the plan. The plan decides whether
      // credentialed access is available, so it must not stay stale after a
      // save. Without this, the login module remained disabled until reload.
      const [next, nextPlan] = await Promise.all([
        getAndroidScanCredentials(review.id),
        getAndroidScanPlan(review.id).catch(() => null),
      ]);
      const accounts = Array.isArray(next.accounts) ? next.accounts : [];
      setStoredCredentials(accounts);
      const savedId = result.account_id || accountId;
      setCheckedAccountIds((current) => current.includes(savedId) ? current : [...current, savedId].slice(0, 2));
      setEditingAccountId("");
      setCredentialUsername(accounts.find((account) => account.id === savedId)?.username || credentialForm.username || "");
      if (nextPlan) setPlan(nextPlan);
      const stored = Array.isArray(result.fields) ? result.fields : [];
      const missing = submitted.filter((kind) => !stored.includes(kind));
      if (missing.length) {
        setCredentialNotice(`Stored: ${stored.join(", ") || "none"}. Not stored: ${missing.join(", ")}.`);
      } else {
        setCredentialNotice(`Stored ${stored.length || result.stored || 0} credential field(s) in the Vault.`);
      }
    } catch (saveError) {
      setCredentialNotice(saveError.message || "Could not save credentials.");
    } finally {
      setCredentialBusy(false);
    }
  }

  async function buildHelper() {
    let extras = {};
    if (helperForm.extras.trim()) {
      try {
        extras = JSON.parse(helperForm.extras);
      } catch {
        setHelperNotice("Extras must be valid JSON.");
        return;
      }
      if (!extras || typeof extras !== "object" || Array.isArray(extras)) {
        setHelperNotice("Extras must be a JSON object.");
        return;
      }
    }
    setHelperBusy(true);
    setHelperNotice("");
    setHelperProbe(null);
    setHelperRaw("");
    try {
      const spec = {
        package_name: `com.helioscan.probe.p${Math.random().toString(16).slice(2, 10)}`,
        label: "HelioScan probe",
        operation: helperForm.operation,
        target_package: helperForm.target_package,
        target_component: helperForm.target_component,
        action: helperForm.action,
        data: helperForm.data,
        permissions: helperForm.permission ? [helperForm.permission] : [],
        extras,
      };
      const helper = await buildAndroidHelper(review.id, { authorization: true, spec });
      setHelpers((current) => [helper, ...current]);
      setHelperNotice(`Built ${helper.helper_id} (${helper.package_name}) with a separate signing certificate.`);
    } catch (buildError) {
      setHelperNotice(buildError.message || "Could not build the helper APK.");
    } finally {
      setHelperBusy(false);
    }
  }

  async function runHelper(helperId) {
    setHelperBusy(true);
    setHelperNotice("");
    setHelperProbe(null);
    setHelperRaw("");
    try {
      // Building the helper is the authorization step. Do not require a second
      // state-changing confirmation just to run the helper that was already
      // built and signed for this review.
      const result = await runAndroidHelper(review.id, helperId, {
        allow_state_changing: true,
        api_level: apiLevel,
        device_mode: deviceMode,
      });
      const probe = result?.evidence?.observations?.[0] || null;
      setHelperProbe(probe);
      setHelperRaw(probe?.excerpt ? String(probe.excerpt) : "");
      setHelperNotice(helperResultSummary(result, probe));
    } catch (runError) {
      setHelperNotice(runError.message || "Could not run the helper APK.");
    } finally {
      setHelperBusy(false);
    }
  }

  const allHelpersSelected = helpers.length > 0 && helpers.every((helper) => selectedHelperIds.has(helper.helper_id));

  function toggleHelperSelection(helperId) {
    setSelectedHelperIds((current) => {
      const next = new Set(current);
      if (next.has(helperId)) next.delete(helperId);
      else next.add(helperId);
      return next;
    });
  }

  function toggleAllHelpers() {
    setSelectedHelperIds(allHelpersSelected ? new Set() : new Set(helpers.map((helper) => helper.helper_id)));
  }

  async function deleteHelpers(helperIds = [], all = false) {
    if (!all && !helperIds.length) return;
    setHelperBusy(true);
    setHelperNotice("");
    try {
      const result = await deleteAndroidHelpers(review.id, { helperIds, all });
      const removed = Array.isArray(result?.helper_ids) ? result.helper_ids : [];
      setHelpers((current) => current.filter((item) => !removed.includes(item.helper_id)));
      setSelectedHelperIds((current) => {
        const next = new Set(current);
        for (const id of removed) next.delete(id);
        return next;
      });
      setHelperNotice(removed.length
        ? `Deleted ${removed.length} helper APK${removed.length === 1 ? "" : "s"}.`
        : "No matching helper APKs were found.");
    } catch (deleteError) {
      setHelperNotice(deleteError.message || "Could not delete the helper APK(s).");
      try {
        const next = await listAndroidHelpers(review.id);
        setHelpers(next.helpers || []);
      } catch { /* keep the current list if refresh fails */ }
    } finally {
      setHelperBusy(false);
    }
  }

  function deleteHelper(helperId) {
    return deleteHelpers([helperId], false);
  }

  function deleteSelectedHelpers() {
    return deleteHelpers([...selectedHelperIds], false);
  }

  function deleteAllHelpers() {
    return deleteHelpers([], true);
  }


  return (
    <div className="scan-page android-scan-panel">
      <ScanHero
        eyebrow="Android assessment"
        title="Dynamic APK testing"
        status={scan?.status}
        actions={(
          <div className="scan-actions">
            <AndroidScanControls
              review={review}
              onRun={onRun}
              onControl={onControl}
              modules={[...selected].filter((id) => selectableSet.has(id))}
              credentialAccountId={checkedAccountIds[0] || null}
              secondaryAccountId={checkedAccountIds[1] || null}
              compact
              apiLevel={apiLevel}
              allowedApiLevels={plan?.arm_translation_required ? (plan.arm_translation_api_levels || [30, 32, 34, 35]) : ANDROID_API_LEVELS}
              onApiLevelChange={(next) => {
                setApiTouched(true);
                setApiLevel(next);
                writeAndroidApiLevel(review.id, next);
              }}
              deviceMode={deviceMode}
              deviceModes={plan?.external_device_required
                ? (plan.device_modes || []).filter((mode) => mode.id === "external")
                : plan?.device_modes}
              allowStateChanging={allowStateChanging}
              onAllowStateChangingChange={setAllowStateChanging}
              deepUiDiscovery={deepUiDiscovery}
              onDeepUiDiscoveryChange={setDeepUiDiscovery}
              blockedReason={blockedReason}
              onDeviceModeChange={(next) => {
                if (next === deviceMode) return;
                changeDeviceMode(next);
              }}
            />
            {!running && scan && (
              <button type="button" className="secondary compact" onClick={() => setShowConfig((value) => !value)}>
                {showConfig ? "Hide configuration" : "Configure"}
              </button>
            )}
          </div>
        )}
      >
        <ScanStats items={[
          { label: "Confirmed", value: counts.confirmed || 0, tone: "danger", hint: "exploited findings" },
          { label: "Inconclusive", value: counts.inconclusive || 0, tone: "warn", hint: "needs validation" },
          {
            label: "Probes",
            value: modules.reduce((total, module) => {
              const listed = Array.isArray(module.commands) ? module.commands.length : 0;
              if (listed) return total + listed;
              if ((module.base_id || module.id) !== "idor") return total;
              const idorHits = (Array.isArray(module.observations) ? module.observations : [])
                .filter((item) => item?.type === "api.idor_result").length;
              return total + (idorHits * 2);
            }, 0),
            hint: "commands executed",
          },
          { label: "Data rows", value: uniqueDataRows, tone: "info", hint: "unique rows extracted" },
          { label: "Duration", value: scan?.duration_ms ? `${Math.round(scan.duration_ms / 1000)}s` : "—", hint: scan?.completed_at ? new Date(scan.completed_at).toLocaleString() : "not finished" },
        ]} />
      </ScanHero>

      {plan?.external_device_required && (
        <div className="alert warn">{plan.emulator_reason}</div>
      )}

      {running && (
        <div className="scan-running-bar">
          <span className="android-spinner" aria-hidden="true" />
          <div>
            <strong>{modules.find((module) => module.status === "running")?.label || (deviceMode === "external" ? "Preparing external device" : "Preparing emulator")}</strong>
            <span>{elapsed}s elapsed</span>
          </div>
          <div className="progress-track"><div className="progress-fill indeterminate" /></div>
        </div>
      )}

      <DeviceView review={review} apiLevel={apiLevel} onOpenDevice={onOpenDevice} />
      {scan?.pending_approval && (
        <section className="android-approval" role="alertdialog" aria-labelledby="android-approval-title">
          <div className="android-approval-head">
            <div>
              <div className="eyebrow">Approval required</div>
              <h3 id="android-approval-title">{scan.pending_approval.label}</h3>
            </div>
            <span className="android-config-chip">{scan.pending_approval.kind || "data mutation"}</span>
          </div>
          <p>{scan.pending_approval.reason}</p>
          {Array.isArray(scan.pending_approval.actions) && scan.pending_approval.actions.length > 0 && (
            <ul className="android-approval-actions">
              {scan.pending_approval.actions.map((action, index) => (
                <li key={`${action.label || "action"}-${index}`}>
                  <strong>{action.label || "Action"}</strong>
                  {action.command && <code>{action.command}</code>}
                </li>
              ))}
            </ul>
          )}
          <div className="android-config-actions">
            <button type="button" className="primary" onClick={() => decideApproval(true)} disabled={approvalBusy}>
              {approvalBusy ? "Recording…" : "Approve and resume"}
            </button>
            <button type="button" className="secondary" onClick={() => decideApproval(false)} disabled={approvalBusy}>
              Decline and skip
            </button>
          </div>
        </section>
      )}
      {showConfig && !running && (
        <div className="android-config">
          <div className="android-config-grid">
<section className="android-config-card">
            <div className="android-config-card-head">
              <div>
                <h3>Credentialed access</h3>
                <p>Optional login for authenticated modules. Secrets are stored in the Vault.</p>
              </div>
              <span className="android-config-chip">{storedCredentials.length ? (credentialUsername ? `stored: ${credentialUsername}` : `${storedCredentials.length} stored`) : "optional"}</span>
            </div>
            <div className="android-credential-list">
              {storedCredentials.length === 0 && <p className="note">No accounts saved yet. Add one below.</p>}
              {storedCredentials.map((account) => {
                const position = checkedAccountIds.indexOf(account.id);
                return (
                  <div className={`android-credential-row${position >= 0 ? " selected" : ""}`} key={account.id}>
                    <label className="android-credential-check">
                      <input type="checkbox" checked={position >= 0} onChange={() => toggleCredentialAccount(account.id)} />
                      <span>
                        <strong>{account.username || account.label || account.id}</strong>
                        <small>{account.label ? `${account.label} · ` : ""}{account.has_password ? "password saved" : "no password"}{account.has_otp ? " · OTP saved" : ""}</small>
                      </span>
                    </label>
                    {position === 0 && <span className="scan-rules-chip blue">primary</span>}
                    {position === 1 && <span className="scan-rules-chip">secondary / IDOR</span>}
                    <div className="android-credential-actions">
                      <button type="button" className="ghost compact" onClick={() => editCredentialAccount(account)}>Edit</button>
                      <button type="button" className="ghost compact" onClick={() => deleteCredentialAccount(account.id)} disabled={credentialBusy}>Delete</button>
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="android-config-actions">
              <button type="button" className="secondary compact" onClick={newCredentialAccount} disabled={credentialBusy}>
                Add account
              </button>
            </div>
            {editingAccountId && (
              <>
                <div className="android-config-fields credentials">
                  <label className="settings-field">
                    <span>Account label</span>
                    <input type="text" value={credentialLabel} onChange={(event) => setCredentialLabel(event.target.value)} placeholder="alice / tenant admin" autoComplete="off" />
                  </label>
                  <label className="settings-field">
                    <span>Username</span>
                    <input type="text" value={credentialForm.username} onChange={(event) => setCredentialForm((current) => ({ ...current, username: event.target.value }))} autoComplete="off" />
                  </label>
                  <label className="settings-field">
                    <span>Password</span>
                    <input type="password" value={credentialForm.password} onChange={(event) => setCredentialForm((current) => ({ ...current, password: event.target.value }))} placeholder="Leave blank to keep the saved password" autoComplete="new-password" />
                  </label>
                  <label className="settings-field">
                    <span>OTP / TOTP</span>
                    <input type="text" value={credentialForm.otp} onChange={(event) => setCredentialForm((current) => ({ ...current, otp: event.target.value }))} autoComplete="off" />
                  </label>
                </div>
                <details className="android-advanced">
                  <summary>Login flow notes</summary>
                  <div className="android-config-fields">
                    <label className="settings-field wide">
                      <span>Steps or hints</span>
                      <input type="text" value={credentialForm.login_steps} onChange={(event) => setCredentialForm((current) => ({ ...current, login_steps: event.target.value }))} placeholder="Optional notes for the login flow" autoComplete="off" />
                    </label>
                  </div>
                </details>
                <div className="android-config-actions">
                  <button type="button" className="secondary compact" onClick={saveCredentials} disabled={credentialBusy}>
                    {credentialBusy ? "Saving..." : "Save account"}
                  </button>
                  <button type="button" className="ghost compact" onClick={() => { setEditingAccountId(""); setCredentialForm({ username: "", password: "", otp: "", login_steps: "" }); }} disabled={credentialBusy}>
                    Cancel
                  </button>
                </div>
              </>
            )}
            {storedCredentials.length > 0 && (
              <p className="note" style={{ marginTop: 8 }}>
                Checked accounts are used when Credentialed access is selected. The first is the primary login; the second is the secondary account for IDOR work.
              </p>
            )}
            {credentialNotice && <p className="note" style={{ marginTop: 8 }}>{credentialNotice}</p>}
          </section>
          <section className="android-config-card">
            <div className="android-config-card-head">
              <div>
                <h3>Helper APK builder</h3>
                <p>Build a signed probe for an exported component. Runs on the device selected above.</p>
              </div>
              <span className="android-config-chip">{helpers.length ? `${helpers.length} built` : "optional"}</span>
            </div>
            <div className="android-config-fields">
              <label className="settings-field">
                <span>Operation</span>
                <select
                  value={helperForm.operation}
                  onChange={(event) => setHelperForm((current) => ({ ...current, operation: event.target.value }))}
                >
                  <option value="permission">Permission self-grant</option>
                  <option value="start_activity">Start exported activity</option>
                  <option value="start_service">Start exported service</option>
                  <option value="bind_service">Bind exported service</option>
                  <option value="send_broadcast">Send broadcast</option>
                  <option value="query_provider">Query content provider</option>
                  <option value="call_provider">Call content provider</option>
                  <option value="open_provider_file">Read exported provider file</option>
                </select>
              </label>
              <label className="settings-field">
                <span>Target package</span>
                <input type="text" value={helperForm.target_package} onChange={(event) => setHelperForm((current) => ({ ...current, target_package: event.target.value }))} placeholder="com.example.app" autoComplete="off" />
              </label>
              <label className="settings-field wide">
                <span>Data URI</span>
                <input type="text" value={helperForm.data} onChange={(event) => setHelperForm((current) => ({ ...current, data: event.target.value }))} placeholder="content://com.example.provider/..." autoComplete="off" />
              </label>
            </div>
            <details className="android-advanced">
              <summary>Advanced options</summary>
              <div className="android-config-fields">
                <label className="settings-field">
                  <span>Target component</span>
                  <input type="text" value={helperForm.target_component} onChange={(event) => setHelperForm((current) => ({ ...current, target_component: event.target.value }))} placeholder="com.example.app/.ExportedActivity" autoComplete="off" />
                </label>
                <label className="settings-field">
                  <span>Permission</span>
                  <input type="text" value={helperForm.permission} onChange={(event) => setHelperForm((current) => ({ ...current, permission: event.target.value }))} placeholder="com.example.permission.ADMIN_OP" autoComplete="off" />
                </label>
                <label className="settings-field">
                  <span>{helperForm.operation === "call_provider" ? "Provider method" : "Action"}</span>
                  <input type="text" value={helperForm.action} onChange={(event) => setHelperForm((current) => ({ ...current, action: event.target.value }))} placeholder={helperForm.operation === "call_provider" ? "withdraw" : "com.example.ACTION"} autoComplete="off" />
                </label>
                <label className="settings-field">
                  <span>Extras (JSON)</span>
                  <input type="text" value={helperForm.extras} onChange={(event) => setHelperForm((current) => ({ ...current, extras: event.target.value }))} placeholder='{"accountId":3,"amount":100}' autoComplete="off" />
                </label>
              </div>
            </details>
            <div className="android-config-actions">
              <button type="button" className="secondary compact" onClick={buildHelper} disabled={helperBusy || running}>
                {helperBusy ? "Working..." : "Build helper APK"}
              </button>
              <span className="note">Uses API {apiLevel} · {deviceMode}.</span>
            </div>
            {helperNotice && (
              <div className="helper-result">
                <p className="note">{helperNotice}</p>
                {helperRaw && (
                  <details className="helper-raw">
                    <summary>{helperProbe?.operation === "open_provider_file" ? "Show raw file excerpt" : "Show raw probe output"}</summary>
                    <VaultMarkedPre text={helperRaw} />
                  </details>
                )}
              </div>
            )}
            {helpers.length > 0 && (
              <>
                <div className="helper-table-toolbar">
                  <span className="note">{selectedHelperIds.size ? `${selectedHelperIds.size} selected` : `${helpers.length} built`}</span>
                  <div className="review-actions">
                    <button type="button" className="ghost compact" onClick={toggleAllHelpers} disabled={helperBusy || running}>
                      {allHelpersSelected ? "Deselect all" : "Select all"}
                    </button>
                    <button type="button" className="secondary compact" onClick={deleteSelectedHelpers} disabled={helperBusy || running || !selectedHelperIds.size}>
                      {helperBusy ? "Deleting..." : `Delete selected${selectedHelperIds.size ? ` (${selectedHelperIds.size})` : ""}`}
                    </button>
                    <button type="button" className="ghost compact danger" onClick={deleteAllHelpers} disabled={helperBusy || running || !helpers.length}>
                      Delete all
                    </button>
                  </div>
                </div>
                <div className="helper-table-wrap">
                  <table className="dynamic-table helper-table">
                    <thead>
                      <tr>
                        <th className="helper-select-col">
                          <input
                            type="checkbox"
                            checked={allHelpersSelected}
                            onChange={toggleAllHelpers}
                            disabled={helperBusy || running}
                            aria-label="Select all helper APKs"
                          />
                        </th>
                        <th>Helper</th><th>Operation</th><th>Package</th><th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {helpers.map((helper) => (
                        <tr key={helper.helper_id} className={selectedHelperIds.has(helper.helper_id) ? "selected" : ""}>
                          <td className="helper-select-col">
                            <input
                              type="checkbox"
                              checked={selectedHelperIds.has(helper.helper_id)}
                              onChange={() => toggleHelperSelection(helper.helper_id)}
                              disabled={helperBusy || running}
                              aria-label={`Select ${helper.helper_id}`}
                            />
                          </td>
                          <td>
                            <strong>{helper.helper_id}</strong>
                            <br />
                            <span className="note">{helper.permissions?.length ? helper.permissions.join(", ") : "no permissions"}</span>
                          </td>
                          <td>{helper.operation}</td>
                          <td><code>{helper.package_name}</code></td>
                          <td>
                            <a href={androidHelperDownloadUrl(review.id, helper.helper_id)}>Download</a>
                            {" · "}
                            <button type="button" className="link-button" onClick={() => runHelper(helper.helper_id)} disabled={helperBusy || running}>
                              Run probe
                            </button>
                            {" · "}
                            <button type="button" className="link-button danger" onClick={() => deleteHelper(helper.helper_id)} disabled={helperBusy || running}>
                              Delete
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </section>
          </div>

      {storedCredentials.some((account) => account.username && account.has_password) && (
        <div className={`alert ${selected.has("login") ? "info" : "warn"}`}>
          {selected.has("login")
            ? "Credentialed coverage: the scan signs in first, then runs every selected check once against the authenticated session."
            : `Credentials${credentialUsername ? ` for ${credentialUsername}` : ""} are stored. Select Credentialed access to sign in before the checks; otherwise the scan runs unauthenticated.`}
        </div>
      )}
      <div className="android-module-toolbar">
        <span className="note">{selectedCount} of {selectableModuleIds.length} selected · saved automatically for this review</span>
        <div className="review-actions">
          <button type="button" className="ghost compact" disabled={busy || !selectableModuleIds.length} onClick={selectAllModules}>Select all</button>
          <button type="button" className="ghost compact" disabled={busy || !selected.size} onClick={deselectAllModules}>Deselect all</button>
        </div>
      </div>
      <div className="android-module-grid">
        {ANDROID_SCAN_MODULES
          .map((module) => {
          const triageModule = plan?.triage?.modules?.[module.id];
          const applicable = triageModule ? triageModule.applicable : module.available;
          const reason = triageModule?.reason || null;
          const tested = triageModule?.tested?.length ? triageModule.tested : module.mastg;
          const manual = triageModule?.manual?.length ? triageModule.manual : module.mastg_manual;
          const needsInstrumentation = ANDROID_INSTRUMENTATION_MODULES.has(module.id) || /Frida|Objection/i.test(module.requires || "");
          const modeBlocked = needsInstrumentation && deviceMode === "playstore";
          return (
            <label key={module.id} className={`android-module ${module.available && applicable && !modeBlocked ? "" : "disabled"}`}>
              <input
                type="checkbox"
                checked={selected.has(module.id) && !modeBlocked}
                disabled={!module.available || !applicable || modeBlocked || running || busy}
                onChange={() => toggle(module.id)}
              />
              <span>
                <strong>{module.label}</strong>
                <small>{module.description}{module.requires ? ` Uses ${module.requires}.` : ""}</small>
                {modeBlocked && <small className="note">Unavailable in Play Store mode because the image is not rootable.</small>}
                {!modeBlocked && needsInstrumentation && deviceMode === "external" && (
                  <small className="note">Requires a rooted external device. If the device cannot be rooted, the scan reports this check as unavailable instead of failing it.</small>
                )}
                {!applicable && <small className="note">Not applicable: {reason || "no matching surface found."}</small>}
                {manual?.length ? (
                  <details className="android-mastg-manual">
                    <summary>Manual / not covered ({manual.length})</summary>
                    <small className="note">{manual.join(", ")}</small>
                  </details>
                ) : null}
              </span>
            </label>
          );
        })}
      </div>
        </div>
      )}

      {scan && Array.isArray(scan.validation_plans) && scan.validation_plans.length > 0 && (
        <details className="scan-evidence">
          <summary>Validation plan <span>{scan.validation_plans.length}</span></summary>
          <div className="scan-observations">
            {scan.validation_plans.map((plan) => (
              <div className={`scan-observation${plan.state === "planned" ? " confirmed" : ""}`} key={plan.finding_id || plan.title}>
                <div className="scan-observation-head">
                  <strong>{plan.finding_id || "finding"}</strong>
                  <Badge tone={plan.state === "manual" ? "warn" : "info"}>{plan.state || "planned"}</Badge>
                </div>
                <p>{plan.title}</p>
                <p className="note">
                  {plan.state === "manual"
                    ? plan.reason
                    : `Modules: ${(plan.modules || []).join(", ")}${plan.preconditions?.length ? ` · preconditions: ${plan.preconditions.join(", ")}` : ""}`}
                </p>
              </div>
            ))}
          </div>
        </details>
      )}
      {scan && Array.isArray(scan.next_modules) && scan.next_modules.length > 0 && (
        <p className="note"><strong>Pending validation modules:</strong> {scan.next_modules.join(", ")}</p>
      )}
      {scan && Array.isArray(scan.adapters) && scan.adapters.length > 0 && (
        <p className="note"><strong>Framework adapters:</strong> {scan.adapters.map((adapter) => `${adapter.label || adapter.id} (${adapter.maturity || "unknown"})`).join(", ")}</p>
      )}
      {scan && <AndroidScanResults review={review} scan={scan} running={running} elapsed={elapsed} vaultEntries={vaultEntries} />}
    </div>
  );
}

function parseHeaderLines(text) {
  const out = {};
  for (const line of String(text || "").split(/\r?\n/)) {
    const index = line.indexOf(":");
    if (index <= 0) continue;
    const name = line.slice(0, index).trim();
    const value = line.slice(index + 1).trim();
    if (name && value) out[name] = value;
  }
  return out;
}

function parseCookieLines(text) {
  const out = {};
  for (const part of String(text || "").split(/[;\n]/)) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name && value) out[name] = value;
  }
  return out;
}

function WebFindingTable({ findings = [], showModule = true }) {
  if (!findings.length) return null;
  return (
    <div className={`web-finding-table${showModule ? "" : " compact"}`}>
      <div className="web-finding-table-head">
        <span>Severity</span>
        <span>Finding</span>
        {showModule && <span>Module</span>}
        <span>Location</span>
        <span />
      </div>
      {findings.map((finding, index) => {
        const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
        const location = evidence[0]?.path || finding.path || "";
        return (
          <details className={`web-finding-row sev-${String(finding.severity || "medium").toLowerCase()}`} key={finding.key || `${finding.title}-${index}`}>
            <summary>
              <Badge tone={finding.severity === "critical" || finding.severity === "high" ? "danger" : finding.severity === "medium" ? "warn" : "neutral"}>
                {finding.severity || "info"}
              </Badge>
              <span className="web-finding-title">{finding.title || finding.key || "Finding"}</span>
              {showModule && <span className="web-finding-module">{finding.module || "—"}</span>}
              <code className="web-finding-location" title={location}>{location || "—"}</code>
              <span className="web-finding-chevron" aria-hidden="true">▸</span>
            </summary>
            <div className="web-finding-body">
              {finding.impact && <p>{finding.impact}</p>}
              {evidence.length > 0 ? (
                <div className="web-finding-evidence">
                  {evidence.map((item, evidenceIndex) => (
                    <div className="web-finding-evidence-item" key={`${item.path || "evidence"}-${evidenceIndex}`}>
                      <div className="web-finding-evidence-head">
                        <code>{item.path || "evidence"}</code>
                        {item.claim && <span>{item.claim}</span>}
                      </div>
                      {item.excerpt && <VaultMarkedPre text={String(item.excerpt).slice(0, 1200)} />}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="note">No evidence recorded for this finding.</p>
              )}
            </div>
          </details>
        );
      })}
    </div>
  );
}

function WebScanResults({ scan, running, elapsed }) {
  const [filter, setFilter] = useState("all");
  const modules = (Array.isArray(scan?.modules) ? scan.modules : []).map((module) => (
    module?.id === "info" && module.status === "confirmed"
      ? { ...module, status: "completed" }
      : module
  ));
  const expansion = useScanExpansion(modules, () => false);
  const counts = scan?.counts || {};
  const current = modules.find((module) => module.status === "running") || scan?.progress?.current;
  const findings = modules.flatMap((module) => Array.isArray(module.findings) ? module.findings.map((finding) => ({ ...finding, module: module.id })) : []);
  const filters = [
    ["all", "All", modules.length],
    ["confirmed", "Confirmed", modules.filter((module) => module.status === "confirmed").length],
    ["inconclusive", "Inconclusive", modules.filter((module) => module.status === "inconclusive").length],
    ["not_reproduced", "Not reproduced", modules.filter((module) => module.status === "not_reproduced").length],
  ];
  const visible = filter === "all" ? modules : modules.filter((module) => module.status === filter);
  return (
    <div className="scan-results">
      <div className="scan-results-head">
        <div>
          <h3>Assessment results</h3>
          {!running && <p>{modules.length} modules · {findings.length} finding${findings.length === 1 ? "" : "s"}</p>}
        </div>
        <div className="scan-results-controls">
          <div className="scan-filter-row">
            {filters.map(([id, label, count]) => (
              <button type="button" key={id} className={`scan-filter${filter === id ? " active" : ""}`} onClick={() => setFilter(id)}>
                {label}<span>{count}</span>
              </button>
            ))}
          </div>
          <div className="scan-expand-row">
            <button type="button" className="scan-filter" onClick={() => expansion.setAll(true)}>Expand all</button>
            <button type="button" className="scan-filter" onClick={() => expansion.setAll(false)}>Collapse all</button>
          </div>
        </div>
      </div>
      <WebFindingTable findings={findings} />
      <div className="scan-module-list">
        {visible.map((module) => {
          const observations = Array.isArray(module.observations) ? module.observations : [];
          const moduleFindings = Array.isArray(module.findings) ? module.findings : [];
          return (
            <details
              className={`scan-module${module.status === "confirmed" ? " confirmed" : ""}`}
              key={module.id}
              open={expansion.isOpen(module.id)}
              onToggle={(event) => expansion.setItem(module.id, event.currentTarget.open)}
            >
              <summary>
                <span className={`scan-module-dot ${scanTone(module.status)}`} />
                <span className="scan-module-title">
                  <strong>{module.label || module.id}</strong>
                  <small>{[].concat(module.wstg || []).join(", ") || "WSTG"}{module.owasp?.length ? ` · ${module.owasp.join(", ")}` : ""}</small>
                </span>
                <Badge tone={scanTone(module.status)}>{statusLabel(module.status)}</Badge>
              </summary>
              <div className="scan-module-body">
                {module.reason && <p className="scan-module-reason">{module.reason}</p>}
                {observations.length > 0 && (
                  <details className="scan-evidence" open={module.status === "confirmed" && !moduleFindings.length}>
                    <summary>Module observations <span>{observations.length}</span></summary>
                    <p className="note">These observations cover the whole module and are not specific to one finding.</p>
                    <div className="scan-observations">
                      {observations.map((observation, index) => (
                        <div className="scan-observation" key={`${observation.type || "observation"}-${index}`}>
                          <div className="scan-observation-head">
                            <strong>{asText(observation.type || observation.parameter, "observation")}</strong>
                            <Badge tone={scanTone(observation.status === "confirmed" ? "confirmed" : "inconclusive")}>{asText(observation.status, "observed")}</Badge>
                          </div>
                          {observation.path && <p><span>Path</span> <code>{observation.path}</code></p>}
                          {observation.url && <p><span>URL</span> <code>{observation.url}</code></p>}
                          {observation.token && <p><span>Token</span> <code>issued</code></p>}
                          {observation.command && <ScanCommand command={{ command: observation.command }} />}
                          <details className="scan-observation-raw">
                            <summary>Raw evidence</summary>
                            <VaultMarkedPre text={JSON.stringify(observation, null, 2)} />
                          </details>
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </div>
            </details>
          );
        })}
        {!visible.length && <p className="scan-empty">No modules match this filter.</p>}
      </div>
    </div>
  );
}

function WebScanPanel({ review, onRun, onControl, mobileBackend = false }) {
  const [state, setState] = useState(review.web_scan || null);
  const [catalog, setCatalog] = useState([]);
  const [runner, setRunner] = useState(null);
  const [target, setTarget] = useState(review.web_scan?.target || iosBaseUrl(review) || "");
  const [authMode, setAuthMode] = useState(review.web_scan?.auth_mode || "none");
  const [headersText, setHeadersText] = useState("");
  const [cookiesText, setCookiesText] = useState("");
  const [token, setToken] = useState("");
  const [loginUrl, setLoginUrl] = useState(review.web_scan?.auth_login_url || "");
  const [usernameField, setUsernameField] = useState(review.web_scan?.auth_username_field || "email");
  const [passwordField, setPasswordField] = useState(review.web_scan?.auth_password_field || "password");
  const [username, setUsername] = useState(review.web_scan?.auth_username || "");
  const [password, setPassword] = useState("");
  const [loginContentType, setLoginContentType] = useState(review.web_scan?.auth_content_type || "json");
  const [allowedHosts, setAllowedHosts] = useState((review.web_scan?.allowed_hosts || []).join(", "));
  const [selected, setSelected] = useState(new Set());
  const [allowStateChanging, setAllowStateChanging] = useState(Boolean(review.web_scan?.allow_state_changing));
  const [showConfig, setShowConfig] = useState(!review.web_scan);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [elapsed, setElapsed] = useState(0);
  const [mobileSessionBusy, setMobileSessionBusy] = useState(false);
  const [mobileSessionNotice, setMobileSessionNotice] = useState("");

  useEffect(() => {
    if (!error) return;
    pushNotification({
      level: "error",
      title: "Web scan",
      message: error,
      key: `web-scan:${review.id}:${error}`,
      ...reviewNotificationContext(review),
      actionLabel: "Open web scan",
      tab: "web-scan",
    });
  }, [review.id, error]);

  useEffect(() => {
    if (!notice) return;
    pushNotification({
      level: "success",
      title: "Web scan",
      message: notice,
      key: `web-scan-notice:${review.id}:${notice}`,
      ...reviewNotificationContext(review),
      actionLabel: "Open web scan",
      tab: "web-scan",
    });
  }, [review.id, notice]);

  useEffect(() => {
    let active = true;
    getWebScan(review.id)
      .then((data) => {
        if (!active) return;
        setCatalog(Array.isArray(data?.catalog) ? data.catalog : []);
        setRunner(data?.runner || null);
        if (data?.web_scan) {
          setState(data.web_scan);
          if (!target) setTarget(data.web_scan.target || "");
          if (!loginUrl) setLoginUrl(data.web_scan.auth_login_url || "");
          if (!username) setUsername(data.web_scan.auth_username || "");
          if (!selected.size) setSelected(new Set((data.web_scan.modules || []).map((module) => module.id)));
        }
      })
      .catch((loadError) => { if (active) setError(loadError.message || "Could not load the web scan."); });
    return () => { active = false; };
  }, [review.id]);

  useEffect(() => {
    if (!state || !["queued", "running", "paused"].includes(state.status)) return undefined;
    const timer = setInterval(() => {
      getWebScan(review.id).then((data) => {
        setState(data?.web_scan || null);
        setRunner(data?.runner || null);
      }).catch(() => {});
    }, 2500);
    return () => clearInterval(timer);
  }, [review.id, state?.status]);

  useEffect(() => {
    if (!state || state.status !== "running") { setElapsed(0); return undefined; }
    const started = state.started_at ? new Date(state.started_at).getTime() : Date.now();
    const tick = () => setElapsed(Math.max(0, Math.round((Date.now() - started) / 1000)));
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [state?.status, state?.started_at]);

  const running = state?.status === "running";
  const paused = state?.status === "paused";
  const active = ["queued", "running", "paused"].includes(state?.status);
  const counts = state?.counts || {};
  const modules = Array.isArray(state?.modules) ? state.modules : [];
  const done = modules.filter((module) => module.status && module.status !== "queued" && module.status !== "running").length;
  const pct = modules.length ? Math.round((done / modules.length) * 100) : 0;
  const current = modules.find((module) => module.status === "running") || state?.progress?.current;
  const catalogEntries = catalog.length ? catalog : [];
  const mobileModuleIds = new Set(["info", "config", "auth", "session", "access", "input", "api", "tls", "error", "defenses", "proxy"]);
  const defaultSelected = catalogEntries
    .filter((entry) => entry.default !== false && (!mobileBackend || mobileModuleIds.has(entry.id)))
    .map((entry) => entry.id);
  const selectedList = selected.size ? [...selected] : defaultSelected;

  function toggleModule(id) {
    setSelected((current) => {
      const next = new Set(current.size ? current : defaultSelected);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function useCapturedMobileSession() {
    setMobileSessionBusy(true);
    setError("");
    setMobileSessionNotice("");
    try {
      const result = await getAndroidProxyFlows(review.id, { limit: 500 });
      const flows = Array.isArray(result?.flows) ? result.flows : [];
      if (!flows.length) throw new Error("No mobile proxy traffic has been captured for this review yet. Exercise the app through the device proxy first.");
      const targetHost = (() => { try { return new URL(target).host.toLowerCase(); } catch { return ""; } })();
      const withAuth = flows.filter((flow) => {
        const headers = flow.request_headers && typeof flow.request_headers === "object" ? flow.request_headers : {};
        return Object.keys(headers).some((name) => /^(?:authorization|proxy-authorization|x-api-key|x-auth-token|cookie)$/i.test(name));
      });
      const preferred = targetHost
        ? withAuth.filter((flow) => { try { return new URL(flow.url).host.toLowerCase() === targetHost; } catch { return false; } })
        : withAuth;
      const flow = (preferred.length ? preferred : withAuth).at(-1);
      if (!flow) throw new Error("Captured mobile traffic has no Authorization or Cookie header. Sign in on the device and retry.");
      const requestHeaders = flow.request_headers || {};
      const authHeaders = {};
      let cookies = "";
      for (const [name, value] of Object.entries(requestHeaders)) {
        if (!value) continue;
        if (/^cookie$/i.test(name)) cookies = String(value);
        else if (/^(?:authorization|proxy-authorization|x-api-key|x-auth-token)$/i.test(name)) authHeaders[name] = String(value);
      }
      if (!cookies && authHeaders.Cookie) cookies = authHeaders.Cookie;
      if (!Object.keys(authHeaders).length && !cookies) throw new Error("Captured mobile traffic has no reusable authorization material.");
      if (!target.trim() && flow.url) {
        const origin = new URL(flow.url);
        setTarget(`${origin.protocol}//${origin.host}`);
      }
      setAuthMode("headers");
      setHeadersText(Object.entries(authHeaders).map(([name, value]) => `${name}: ${value}`).join("\n"));
      if (cookies) setCookiesText(cookies);
      setMobileSessionNotice(`Loaded mobile session material from ${flow.url}.`);
    } catch (sessionError) {
      setMobileSessionNotice("");
      setError(sessionError.message || "Could not load the captured mobile session.");
    } finally {
      setMobileSessionBusy(false);
    }
  }

  async function start() {
    setBusy(true);
    setError("");
    setNotice("");
    if (!target.trim()) {
      setError("Enter a target URL before starting the web scan.");
      setShowConfig(true);
      setBusy(false);
      return;
    }
    if (authMode === "login" && (!loginUrl.trim() || !username.trim() || !password)) {
      setError("Enter the login URL, username, and password before starting the web scan. Passwords are not stored, so re-enter the password for each run.");
      setShowConfig(true);
      setBusy(false);
      return;
    }
    try {
      const auth = { mode: authMode };
      const headers = parseHeaderLines(headersText);
      if (token.trim()) headers.Authorization = `Bearer ${token.trim()}`;
      if (Object.keys(headers).length) auth.headers = headers;
      const cookies = parseCookieLines(cookiesText);
      if (Object.keys(cookies).length) auth.cookies = cookies;
      if (authMode === "login") {
        auth.login = {
          url: loginUrl.trim(),
          usernameField: usernameField.trim() || "email",
          passwordField: passwordField.trim() || "password",
          username,
          password,
          contentType: loginContentType,
        };
      }
      const next = await onRun(review.id, {
        authorization: true,
        target: target.trim(),
        auth,
        modules: selectedList,
        allow_state_changing: allowStateChanging,
        allowed_hosts: allowedHosts.split(",").map((item) => item.trim()).filter(Boolean),
      });
      if (next) setState(next.web_scan || state);
      setNotice("Web scan started.");
      setShowConfig(false);
    } catch (runError) {
      setError(runError.message || "Could not start the web scan.");
    } finally {
      setBusy(false);
    }
  }

  async function control(action) {
    setBusy(true);
    setError("");
    try {
      const next = await onControl(review.id, action);
      if (next) setState(next.web_scan || state);
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} the web scan.`);
    } finally {
      setBusy(false);
    }
  }

  const statusTone = state?.status === "completed" ? "success" : state?.status === "failed" ? "danger" : state?.status === "cancelled" ? "neutral" : "info";

  return (
    <div className="scan-page web-scan-panel">
      <ScanHero
        eyebrow={mobileBackend ? "Mobile backend assessment" : "Web assessment"}
        title={mobileBackend ? "Backend and WebView testing" : "Dynamic web testing"}
        description={mobileBackend
          ? "Use the captured mobile session to test the app's backend, API, and WebView surfaces with the full web scanning engine."
          : "Authenticated crawling, OWASP WSTG checks, API probes, and proof-backed HTTP findings."}
        status={state?.status}
        actions={(
          <div className="scan-actions">
            {!running && !paused && (
              <button type="button" className="primary compact" onClick={start} disabled={busy}>
                {busy ? "Starting..." : state ? "Run again" : "Run web scan"}
              </button>
            )}
            {running && <button type="button" className="secondary compact" onClick={() => control("pause")} disabled={busy}>Pause</button>}
            {paused && <button type="button" className="primary compact" onClick={() => control("resume")} disabled={busy}>Resume</button>}
            {active && <button type="button" className="secondary compact" onClick={() => control("cancel")} disabled={busy}>Stop</button>}
            {state && !active && <button type="button" className="secondary compact" onClick={() => control("restart")} disabled={busy}>Restart</button>}
            <button type="button" className="secondary compact" onClick={() => setShowConfig((value) => !value)}>
              {showConfig ? "Hide configuration" : "Configure"}
            </button>
          </div>
        )}
      >
        <ScanStats items={[
          { label: "Confirmed", value: counts.confirmed || 0, tone: "danger", hint: "reproduced" },
          { label: "Modules", value: modules.length, hint: `${done} complete` },
          { label: "Observations", value: modules.reduce((total, module) => total + (module.observations?.length || 0), 0), tone: "info", hint: "request/response evidence" },
          { label: "Findings", value: modules.reduce((total, module) => total + (module.findings?.length || 0), 0), tone: "warn", hint: "mapped to WSTG" },
          { label: "Duration", value: state?.duration_ms ? `${Math.round(state.duration_ms / 1000)}s` : running ? `${elapsed}s` : "—", hint: state?.completed_at ? new Date(state.completed_at).toLocaleString() : "not finished" },
        ]} />
        <div className="scan-target-bar">
          <span className={`scan-target-dot${runner?.online ? " online" : ""}`} />
          <span>{runner?.online ? "Runner online" : runner?.configured === false ? "Runner not configured" : "Runner offline"}</span>
          <code>{state?.target || target || "target not set"}</code>
        </div>
      </ScanHero>


      {showConfig && !running && (
        <div className="web-scan-config">
          <label className="settings-field">
            <span>Target URL</span>
            <input value={target} onChange={(event) => setTarget(event.target.value)} placeholder="http://juice-shop:3000" />
            <small className="settings-hint">The runner is a separate container. Use http://web for this app or host.docker.internal for host services; add internal hosts to Allowed extra hosts.</small>
          </label>
          <div className="web-scan-grid">
            <label className="settings-field">
              <span>Authentication</span>
              <select value={authMode} onChange={(event) => setAuthMode(event.target.value)}>
                <option value="none">None</option>
                <option value="headers">Headers / bearer token</option>
                <option value="login">Login with credentials</option>
              </select>
            </label>
            <label className="settings-field">
              <span>Allowed extra hosts</span>
              <input value={allowedHosts} onChange={(event) => setAllowedHosts(event.target.value)} placeholder="juice-shop, staging.example.test" />
            </label>
          </div>
          {FEATURES.mobileBackendScan && (
            <div className="review-actions" style={{ justifyContent: "flex-start", marginTop: 8 }}>
              <button type="button" className="secondary compact" onClick={useCapturedMobileSession} disabled={mobileSessionBusy}>
                {mobileSessionBusy ? "Reading device traffic..." : "Use captured mobile session"}
              </button>
              {mobileSessionNotice && <span className="note">{mobileSessionNotice}</span>}
            </div>
          )}
          {authMode === "headers" && (
            <>
              <label className="settings-field">
                <span>Bearer token <small>optional</small></span>
                <input type="password" value={token} onChange={(event) => setToken(event.target.value)} autoComplete="off" />
              </label>
              <label className="settings-field">
                <span>Additional headers <small>Name: value per line</small></span>
                <textarea className="context-input" value={headersText} onChange={(event) => setHeadersText(event.target.value)} placeholder={"Authorization: Bearer <token>\nX-API-Key: <key>"} />
              </label>
              <label className="settings-field">
                <span>Cookies <small>name=value; name=value</small></span>
                <textarea className="context-input" value={cookiesText} onChange={(event) => setCookiesText(event.target.value)} placeholder="session=...; csrftoken=..." />
              </label>
            </>
          )}
          {authMode === "login" && (
            <div className="web-scan-grid">
              <label className="settings-field"><span>Login URL</span><input value={loginUrl} onChange={(event) => setLoginUrl(event.target.value)} placeholder="/rest/user/login" /></label>
              <label className="settings-field"><span>Content type</span><select value={loginContentType} onChange={(event) => setLoginContentType(event.target.value)}><option value="json">JSON</option><option value="form">Form</option></select></label>
              <label className="settings-field"><span>Username field</span><input value={usernameField} onChange={(event) => setUsernameField(event.target.value)} /></label>
              <label className="settings-field"><span>Password field</span><input value={passwordField} onChange={(event) => setPasswordField(event.target.value)} /></label>
              <label className="settings-field"><span>Username</span><input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="off" /></label>
              <label className="settings-field"><span>Password</span><input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="new-password" /></label>
            </div>
          )}
          <div className="web-module-grid">
            {catalogEntries.map((entry) => (
              <label className={`web-module-option${selectedList.includes(entry.id) ? " selected" : ""}`} key={entry.id}>
                <input type="checkbox" checked={selectedList.includes(entry.id)} onChange={() => toggleModule(entry.id)} />
                <span>
                  <strong>{entry.label}</strong>
                  <small>{entry.wstg?.join(", ")} · {entry.owasp?.join(", ")}</small>
                </span>
              </label>
            ))}
          </div>
          <label className="settings-check">
            <input type="checkbox" checked={allowStateChanging} onChange={(event) => setAllowStateChanging(event.target.checked)} />
            <span>
              <strong>Allow state-changing probes</strong>
              <small>Login attempts, SQL-injection login probes, and rate-limit checks. Only use on an authorized target.</small>
            </span>
          </label>
        </div>
      )}

      {state && <WebScanResults scan={state} running={running} elapsed={elapsed} />}
      {!state && <p className="note">Configure a target and run the web scan. The suite maps each module to OWASP WSTG and Top 10:2021 categories.</p>}
    </div>
  );
}

function sourceLabel(source) {
  if (source === "library") return "Library rule";
  if (source === "both") return "pre-scan + AI";
  if (source === "llm" || source === "ai") return "AI";
  if (source === "web_scan") return "dynamic web scan";
  if (source === "android_scan") return "dynamic Android scan";
  if (source === "dynamic") return "dynamic verification";
  if (source === "deterministic") return "pre-scan";
  return "pre-scan";
}

function hasWebStack(review) {
  const stack = String(review?.stack || "").trim();
  if (!stack) return false;
  if (/^(unknown|not detected|n\/a|android|ios)$/i.test(stack)) return false;
  return /(node|javascript|typescript|react|angular|vue|next|nuxt|svelte|php|laravel|symfony|python|django|flask|fastapi|ruby|rails|java|spring|asp\.net|\.net|golang|\bgo\b|express|web|html|css|wordpress|drupal|jquery|graphql|rest)/i.test(stack);
}

function iosBaseUrl(review) {
  const urls = review?.partial?.ios?.summary?.urls || review?.partial?.ios?.urls || [];
  for (const item of urls) {
    if (typeof item === "string") {
      try {
        const url = new URL(item);
        return `${url.protocol}//${url.host}`;
      } catch { /* keep looking */ }
    }
    if (item?.scheme && item?.host) return `${item.scheme}://${item.host}`;
  }
  return "";
}


const RUN_HISTORY_TYPES = {
  dynamic: { label: "Dynamic verification", tab: "dynamic" },
  android_scan: { label: "Android scan", tab: "android-scan" },
  web_scan: { label: "Web scan", tab: "web-scan" },
};

function runCountsLabel(counts) {
  if (!counts || typeof counts !== "object") return "";
  const order = ["confirmed", "not_reproduced", "inconclusive", "skipped", "failed", "total"];
  return order
    .filter((key) => Number(counts[key]) > 0)
    .map((key) => `${Number(counts[key])} ${key.replace(/_/g, " ")}`)
    .join(" · ");
}

function currentRunEntries(review) {
  const entries = [];
  if (review?.dynamic) {
    entries.push({
      id: "current-dynamic",
      type: "dynamic",
      type_label: "Dynamic verification",
      status: review.dynamic.status || "unknown",
      target: review.dynamic.target || null,
      started_at: review.dynamic.started_at || review.dynamic.queued_at || null,
      completed_at: review.dynamic.completed_at || null,
      counts: review.dynamic.counts || null,
      module_count: Array.isArray(review.dynamic.results) ? review.dynamic.results.length : 0,
      current: true,
    });
  }
  if (review?.android_scan) {
    entries.push({
      id: "current-android_scan",
      type: "android_scan",
      type_label: "Android scan",
      status: review.android_scan.status || "unknown",
      target: review.android_scan.device_mode ? `Android ${review.android_scan.device_mode}` : null,
      started_at: review.android_scan.started_at || null,
      completed_at: review.android_scan.completed_at || null,
      counts: review.android_scan.counts || null,
      module_count: Array.isArray(review.android_scan.modules) ? review.android_scan.modules.length : 0,
      current: true,
    });
  }
  if (review?.web_scan) {
    entries.push({
      id: "current-web_scan",
      type: "web_scan",
      type_label: "Web scan",
      status: review.web_scan.status || "unknown",
      target: review.web_scan.target || null,
      started_at: review.web_scan.started_at || null,
      completed_at: review.web_scan.completed_at || null,
      counts: review.web_scan.counts || null,
      module_count: Array.isArray(review.web_scan.modules) ? review.web_scan.modules.length : 0,
      current: true,
    });
  }
  return entries;
}

function RunHistoryPanel({ review, onOpenTab, onRefresh }) {
  const [runs, setRuns] = useState(Array.isArray(review.run_history) ? review.run_history : []);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [selected, setSelected] = useState(null);
  const [detailId, setDetailId] = useState("");

  useEffect(() => {
    setRuns(Array.isArray(review.run_history) ? review.run_history : []);
  }, [review.run_history]);

  useEffect(() => {
    let active = true;
    getRunHistory(review.id)
      .then((next) => { if (active) setRuns(Array.isArray(next) ? next : []); })
      .catch((loadError) => { if (active) setError(loadError.message || "Could not load run history."); });
    return () => { active = false; };
  }, [review.id]);

  const entries = [...currentRunEntries(review), ...runs];

  async function viewArchived(entry) {
    setDetailId(entry.id);
    setError("");
    try {
      const run = await getRunHistoryRun(review.id, entry.id);
      setSelected({ entry, run });
    } catch (viewError) {
      setError(viewError.message || "Could not load that archived run.");
    } finally {
      setDetailId("");
    }
  }

  async function removeArchived(entry) {
    if (!window.confirm(`Remove the archived ${entry.type_label || entry.type} run from ${entry.archived_at ? new Date(entry.archived_at).toLocaleString() : "history"}?`)) return;
    setBusy(entry.id);
    setError("");
    try {
      const next = await deleteRunHistoryRun(review.id, entry.id);
      setRuns(Array.isArray(next) ? next : []);
      if (selected?.entry?.id === entry.id) setSelected(null);
      pushNotification({ level: "success", title: "Run history", message: `Removed an archived ${entry.type_label || entry.type} run.`, key: `history-remove:${entry.id}` });
    } catch (removeError) {
      setError(removeError.message || "Could not remove that archived run.");
    } finally {
      setBusy("");
    }
  }

  async function clearArchived() {
    if (!runs.length) return;
    if (!window.confirm(`Clear all ${runs.length} archived run${runs.length === 1 ? "" : "s"}? The current run is not affected.`)) return;
    setBusy("clear");
    setError("");
    try {
      await clearRunHistory(review.id);
      setRuns([]);
      setSelected(null);
      pushNotification({ level: "success", title: "Run history", message: "Archived runs cleared.", key: `history-clear:${review.id}` });
    } catch (clearError) {
      setError(clearError.message || "Could not clear archived runs.");
    } finally {
      setBusy("");
    }
  }

  async function removeCurrent(entry) {
    if (!window.confirm(`Remove the current ${entry.type_label} results? This cannot be undone.`)) return;
    setBusy(entry.id);
    setError("");
    try {
      if (entry.type === "dynamic") await deleteDynamicVerification(review.id);
      else if (entry.type === "android_scan") await deleteAndroidScan(review.id);
      else if (entry.type === "web_scan") await deleteWebScan(review.id);
      await onRefresh?.();
      pushNotification({ level: "success", title: "Run history", message: `${entry.type_label} results removed.`, key: `history-current-remove:${entry.id}` });
    } catch (removeError) {
      setError(removeError.message || `Could not remove the current ${entry.type_label} results.`);
    } finally {
      setBusy("");
    }
  }

  function statusTone(status) {
    if (["completed", "succeeded"].includes(status)) return "success";
    if (["failed", "confirmed"].includes(status)) return "danger";
    if (["running", "queued"].includes(status)) return "info";
    if (["paused", "partial", "inconclusive"].includes(status)) return "warn";
    return "neutral";
  }

  const selectedRun = selected?.run?.run || null;

  return (
    <div className="panel run-history-panel">
      <div className="preview-head">
        <div>
          <div className="eyebrow">Run history</div>
          <h3>Dynamic verification and scan runs</h3>
        </div>
        <div className="review-actions">
          <button type="button" className="secondary compact" disabled={!runs.length || busy === "clear"} onClick={clearArchived}>
            {busy === "clear" ? "Clearing…" : `Clear archived${runs.length ? ` (${runs.length})` : ""}`}
          </button>
        </div>
      </div>
      <p className="note" style={{ marginTop: 0 }}>
        Current runs stay in their own tabs. Starting a new run archives the previous one here, where it can be reviewed or removed.
      </p>
      {error && <p className="error-text">{error}</p>}

      <div className="run-history-list">
        {entries.map((entry) => (
          <div className={`run-history-row${entry.current ? " current" : ""}`} key={`${entry.type}:${entry.id}`}>
            <div className="run-history-main">
              <div className="run-history-title">
                <strong>{entry.type_label || entry.type}</strong>
                <Badge tone={statusTone(entry.status)}>{entry.status || "unknown"}</Badge>
                {entry.current && <span className="run-history-current">Current</span>}
              </div>
              <span className="run-history-meta">
                {entry.target ? <><code>{entry.target}</code>{entry.started_at ? " · " : ""}</> : null}
                {entry.started_at ? new Date(entry.started_at).toLocaleString() : ""}
                {entry.module_count ? ` · ${entry.module_count} ${entry.type === "dynamic" ? "check" : "module"}${entry.module_count === 1 ? "" : "s"}` : ""}
              </span>
              {runCountsLabel(entry.counts) && <span className="run-history-counts">{runCountsLabel(entry.counts)}</span>}
              {entry.archived_at && <span className="run-history-archived">Archived {new Date(entry.archived_at).toLocaleString()}</span>}
            </div>
            <div className="run-history-actions">
              {entry.current ? (
                <>
                  <button type="button" className="secondary compact" onClick={() => onOpenTab?.(RUN_HISTORY_TYPES[entry.type]?.tab || "overview")}>Open</button>
                  <button type="button" className="ghost compact danger-text" disabled={Boolean(busy) || ["queued", "running", "paused"].includes(entry.status)} onClick={() => removeCurrent(entry)}>
                    {busy === entry.id ? "Removing…" : "Remove"}
                  </button>
                </>
              ) : (
                <>
                  <button type="button" className="secondary compact" disabled={Boolean(detailId)} onClick={() => viewArchived(entry)}>
                    {detailId === entry.id ? "Loading…" : "View"}
                  </button>
                  <button type="button" className="ghost compact danger-text" disabled={Boolean(busy)} onClick={() => removeArchived(entry)}>
                    {busy === entry.id ? "Removing…" : "Remove"}
                  </button>
                </>
              )}
            </div>
          </div>
        ))}
        {!entries.length && (
          <div className="history-empty">No dynamic verification or scan runs yet.</div>
        )}
      </div>

      {selected && selectedRun && (
        <div className="run-history-detail">
          <div className="preview-head">
            <div>
              <div className="eyebrow">{selected.entry.type_label}</div>
              <h4>{selected.entry.status} · {selected.entry.archived_at ? new Date(selected.entry.archived_at).toLocaleString() : "archived run"}</h4>
            </div>
            <button type="button" className="ghost compact" onClick={() => setSelected(null)}>Close</button>
          </div>
          {selectedRun.target && <p className="note">Target: <code>{selectedRun.target}</code></p>}
          {Array.isArray(selectedRun.modules) && selectedRun.modules.length > 0 && (
            <div className="dynamic-table-wrap">
              <table className="dynamic-table">
                <thead><tr><th>Module</th><th>Result</th><th>Reason</th></tr></thead>
                <tbody>
                  {selectedRun.modules.map((module) => (
                    <tr key={module.id || module.label}>
                      <td><strong>{module.label || module.id}</strong></td>
                      <td><Badge tone={statusTone(module.status)}>{module.status || "—"}</Badge></td>
                      <td>{module.reason || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {Array.isArray(selectedRun.results) && selectedRun.results.length > 0 && (
            <div className="dynamic-table-wrap">
              <table className="dynamic-table">
                <thead><tr><th>Finding</th><th>Result</th><th>Reason</th></tr></thead>
                <tbody>
                  {selectedRun.results.map((result) => (
                    <tr key={result.id || result.title}>
                      <td><strong>{result.id || result.title}</strong><small>{result.title || ""}</small></td>
                      <td><Badge tone={statusTone(result.status)}>{result.status || "—"}</Badge></td>
                      <td>{result.reason || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <details className="dynamic-detail">
            <summary>Full archived evidence</summary>
            <VaultMarkedPre className="triage-excerpt" text={JSON.stringify(selected.run, null, 2)} />
          </details>
        </div>
      )}
    </div>
  );
}

function IosExplorerPanel({ review }) {
  const summary = review.partial?.ios || null;
  const [view, setView] = useState("info");
  const [info, setInfo] = useState(null);
  const [tree, setTree] = useState(null);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(null);
  const [preview, setPreview] = useState(null);
  const [busy, setBusy] = useState("");

  useEffect(() => {
    let active = true;
    setError("");
    Promise.allSettled([getIosInfo(review.id), getIosTree(review.id)]).then(([infoResult, treeResult]) => {
      if (!active) return;
      if (infoResult.status === "fulfilled") setInfo(infoResult.value);
      if (treeResult.status === "fulfilled") setTree(treeResult.value);
      if (infoResult.status === "rejected" && treeResult.status === "rejected") {
        setError(infoResult.reason?.message || treeResult.reason?.message || "Could not load the iOS package.");
      }
    });
    return () => { active = false; };
  }, [review.id]);

  async function openEntry(entry) {
    setBusy(entry.path);
    setSelected(entry.path);
    try {
      const body = await getIosEntry(review.id, entry.path);
      setPreview(body);
    } catch (previewError) {
      setPreview({ error: previewError.message || "Could not read this file.", path: entry.path });
    } finally {
      setBusy("");
    }
  }

  const app = info?.app || {};
  const signing = info?.signing || {};
  const entitlements = info?.entitlements || {};
  const privacy = info?.privacy || null;
  const ats = app.ats || {};
  const entries = (tree?.entries || []).filter((entry) => !entry.directory);
  const profiles = Array.isArray(signing.profiles) ? signing.profiles : [];
  const managedAssemblies = Array.isArray(info?.managed_assemblies) ? info.managed_assemblies : [];
  const configHits = Array.isArray(info?.config_hits) ? info.config_hits : [];
  const tabs = [
    ["info", "Info.plist"],
    ["files", "IPA files"],
    ["assemblies", "Managed assemblies"],
    ["entitlements", "Entitlements"],
    ["privacy", "Privacy"],
  ];

  return (
    <div className="panel apk-explorer ios-explorer">
      <div className="preview-head">
        <h3>iOS explorer</h3>
        <div className="apk-explorer-tabs">
          {tabs.map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={view === id ? "ghost active" : "ghost"}
              onClick={() => { setView(id); setSelected(null); setPreview(null); }}
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      {error && <div className="alert error">{error}</div>}

      {view === "info" && (
        <>
          <div className="fact-grid ios-fact-grid" style={{ marginBottom: 14 }}>
            <div className="fact"><span>Bundle</span><strong>{app.bundle_id || summary?.bundle_id || "—"}</strong><small>{info?.summary?.format || summary?.format || "ipa"}</small></div>
            <div className="fact"><span>Version</span><strong>{app.version || summary?.version || "—"}</strong><small>build {app.build || summary?.build || "—"}</small></div>
            <div className="fact"><span>Minimum OS</span><strong>{app.min_os || summary?.min_os || "—"}</strong><small>{app.platform || summary?.platform || "iOS"}</small></div>
            <div className="fact"><span>Profiles</span><strong>{profiles.length ? profiles.map((item) => item.type || "profile").join(", ") : "—"}</strong><small>{signing.encrypted ? "FairPlay encrypted" : "binary not reported encrypted"}</small></div>
            <div className="fact"><span>Managed assemblies</span><strong>{managedAssemblies.length}</strong><small>{formatBytes(info?.managed_bytes || 0)} scanned</small></div>
          </div>

          <details className="apk-framework" open>
            <summary><strong>Info.plist posture</strong></summary>
            <div className="apk-framework-grid">
              <div>
                <ul>
                  <li>ATS arbitrary loads: <strong>{ats.allows_arbitrary_loads ? "enabled" : "disabled"}</strong></li>
                  <li>ATS WebView loads: <strong>{ats.allows_arbitrary_loads_in_web_content ? "enabled" : "disabled"}</strong></li>
                  <li>ATS local networking: <strong>{ats.allows_local_networking ? "enabled" : "disabled"}</strong></li>
                  <li>File sharing: <strong>{app.file_sharing ? "enabled" : "disabled"}</strong></li>
                  <li>Open in place: <strong>{app.open_documents_in_place ? "enabled" : "disabled"}</strong></li>
                </ul>
              </div>
              <div>
                <ul>
                  <li>URL schemes: <strong>{(app.url_schemes || []).join(", ") || "none"}</strong></li>
                  <li>App groups: <strong>{(entitlements.app_groups || []).join(", ") || "none"}</strong></li>
                  <li>Keychain groups: <strong>{(entitlements.keychain_groups || []).join(", ") || "none"}</strong></li>
                  <li>Associated domains: <strong>{(entitlements.associated_domains || []).join(", ") || "none"}</strong></li>
                  <li>Privacy manifest: <strong>{privacy ? "present" : "not found"}</strong></li>
                </ul>
              </div>
            </div>
          </details>

          {profiles.length ? (
            <div className="ios-section">
              <h4>Provisioning profiles</h4>
              <div className="dynamic-table-wrap">
                <table className="dynamic-table">
                  <thead><tr><th>Type</th><th>Team</th><th>Expires</th><th>State</th></tr></thead>
                  <tbody>
                    {profiles.map((profile, index) => (
                      <tr key={`${profile.path || profile.type || "profile"}-${index}`}>
                        <td>{profile.type || "—"}</td>
                        <td><code>{profile.team_id || "—"}</code></td>
                        <td>{profile.expires || profile.expires_at || "—"}</td>
                        <td>
                          <span className="ios-profile-state">
                            {profile.expired ? <Badge tone="danger">expired</Badge> : "valid"}
                            {profile.get_task_allow ? <Badge tone="warn">get-task-allow</Badge> : null}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}
        </>
      )}

      {view === "files" && (
        <>
          <div className="apk-explorer-meta">
            <span className="note">
              {entries.length} of {tree?.count || 0} files{tree?.truncated ? " (truncated)" : ""}
            </span>
          </div>
          <input
            type="search"
            className="apk-explorer-search"
            value={query}
            placeholder="Filter package files"
            onChange={(event) => setQuery(event.target.value)}
          />
          <div className="apk-explorer-grid">
            <div className="apk-file-list">
              <FileDirectoryTree
                key="ios-package-files"
                entries={entries}
                query={query}
                selectedPath={selected || ""}
                onSelect={openEntry}
                emptyText="No matching files."
              />
            </div>
            <div className="apk-preview">
              {!selected && <p className="note">Select a file to preview it. Binary plists and Mach-O files are shown as binary; use download for offline tools.</p>}
              {selected && busy === selected && <p className="note">Loading...</p>}
              {selected && busy !== selected && preview?.error && (
                <div className="alert error">
                  <p>{preview.error}</p>
                  <a className="secondary" href={iosFileUrl(review.id, selected, { download: true })}>Download</a>
                </div>
              )}
              {selected && busy !== selected && preview && !preview.error && preview.text != null && (
                <>
                  <div className="context-actions">
                    <span className="note mono">{preview.path}</span>
                    <a className="secondary" href={iosFileUrl(review.id, preview.path, { download: true })}>Download</a>
                  </div>
                  <pre className="apk-code">{preview.text}</pre>
                </>
              )}
              {selected && busy !== selected && preview && !preview.error && preview.text == null && (
                <div className="context-actions">
                  <span className="note">Binary file · {formatBytes(preview.size || 0)} · {preview.kind}</span>
                  <a className="secondary" href={iosFileUrl(review.id, preview.path, { download: true })}>Download</a>
                </div>
              )}
            </div>
          </div>
        </>
      )}

      {view === "entitlements" && (
        <div className="ios-section">
          <h4>Entitlements</h4>
          <p className="note">Parsed from the embedded profile and code signature. Raw values are shown for static review only.</p>
          <VaultMarkedPre className="apk-code" text={JSON.stringify(entitlements, null, 2)} />
        </div>
      )}

      {view === "assemblies" && (
        <div className="ios-section">
          <h4>Managed assemblies</h4>
          <p className="note">
            {managedAssemblies.length} .NET/MAUI assembly(s), {formatBytes(info?.managed_bytes || 0)} scanned.
            Printable UTF-8 and UTF-16 strings are checked for credentials, endpoints, and configuration identifiers.
          </p>
          {managedAssemblies.length ? (
            <div className="dynamic-table-wrap">
              <table className="dynamic-table">
                <thead><tr><th>Assembly</th><th>Size</th><th>Strings</th><th>Secrets</th><th>Config</th></tr></thead>
                <tbody>
                  {managedAssemblies.map((assembly) => (
                    <tr key={assembly.path}>
                      <td><code>{assembly.path}</code></td>
                      <td>{formatBytes(assembly.size || 0)}</td>
                      <td>{assembly.strings_scanned || 0}</td>
                      <td>{assembly.secret_hits || 0}</td>
                      <td>{assembly.config_hits || 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="note">No .dll or .exe managed assemblies were found in the package.</p>
          )}
          {configHits.length ? (
            <>
              <h4 className="ios-subheading">Embedded configuration values</h4>
              <div className="dynamic-table-wrap">
                <table className="dynamic-table">
                  <thead><tr><th>Type</th><th>Assembly</th><th>Redacted value</th></tr></thead>
                  <tbody>
                    {configHits.map((hit, index) => (
                      <tr key={`${hit.type}:${hit.source}:${index}`}>
                        <td>{hit.type || "configuration"}</td>
                        <td><code>{hit.source || "—"}</code></td>
                        <td><code>{hit.redacted || "—"}</code></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="note">Full values are captured in the Vault when the analyzer can extract them.</p>
            </>
          ) : null}
        </div>
      )}

      {view === "privacy" && (
        <div className="ios-section">
          <h4>Privacy manifest</h4>
          {privacy ? (
            <VaultMarkedPre className="apk-code" text={JSON.stringify(privacy, null, 2)} />
          ) : (
            <p className="note">No PrivacyInfo.xcprivacy manifest was found in the package.</p>
          )}
        </div>
      )}
    </div>
  );
}
function ReviewView({ review, prefs, onDashboard, onRerun, onNewProject, onCancel, onPause, onResume, onRestart, onStart, onContextChange, onMetadataChange, onMarkFalsePositive, onBulkMarkFalsePositive, onFindingChanged, onDelete, onVerify, onCancelVerify, onAndroidScan, onAndroidScanControl, onWebScan, onWebScanControl, onOpenReview, onSaveProject, onNotify, onOpenDevice, onRefresh, canControlAndroid = false }) {
  const finished = review.status === "completed";
  const failed = review.status === "failed";
  const cancelled = review.status === "cancelled";
  const paused = review.status === "paused";
  const running = review.status === "running";
  const queued = review.status === "queued";
  const draft = review.status === "draft";
  const isApk = Boolean(review.partial?.apk)
    || review.stack === "Android (APK)"
    || /\.(apk|aab|apks|xapk|apkm)$/i.test(String(review.filename || ""));
  const isIos = (Boolean(review.partial?.ios) && String(review.partial?.ios?.format || "").toLowerCase() !== "source")
    || /\.ipa$/i.test(String(review.filename || ""));
  const isIosSource = String(review.partial?.ios?.format || "").toLowerCase() === "source";
  const isIosFamily = isIos || isIosSource;
  const isDotNetMobile = /\.NET\s*(?:MAUI|Xamarin)|\bMAUI\b|\bXamarin\b/i.test(`${review.stack || ""} ${review.partial?.stack || ""}`);
  const isMobile = isApk || isIosFamily || isDotNetMobile;
  // Web scanning belongs to web and mixed source reviews. APK and mobile
  // framework reviews use the device surfaces and do not expose web scanning.
  const hasWeb = !isApk && !isDotNetMobile && hasWebStack(review);
  const vaultLive = ["queued", "running"].includes(review.status)
    || ["queued", "running"].includes(review.android_scan?.status)
    || ["queued", "running"].includes(review.web_scan?.status);
  const requestedTab = useRef(new URLSearchParams(window.location.search).get("tab")).current;
  const [activeTab, setActiveTab] = useState(draft ? "setup" : (requestedTab || "overview"));
  const [agentMounted, setAgentMounted] = useState(requestedTab === "agent");
  const [compactTabs, setCompactTabs] = useState(false);
  const projectTabsRef = useRef(null);
  const projectTabButtonsRef = useRef(null);
  const [versions, setVersions] = useState([]);
  useEffect(() => {
    let active = true;
    getReviewVersions(review.id)
      .then((next) => { if (active) setVersions(next); })
      .catch(() => {});
    return () => { active = false; };
  }, [review.id]);

  const [aiSettings, setAiSettings] = useState(null);

  useEffect(() => {
    if (!review.llm_error || isBudgetNotice(review.llm_error) || /spawn E2BIG/i.test(review.llm_error)) return;
    pushNotification({
      level: "error",
      title: "AI review did not complete",
      message: `Requested ${review.review_mode_requested || "AI"}, but the run fell back to deterministic checks. ${review.llm_error}`,
      key: `llm-error:${review.id}:${review.llm_error}`,
      ...reviewNotificationContext(review),
      actionLabel: "Open review",
    });
  }, [review.id, review.llm_error, review.review_mode_requested]);

  useEffect(() => {
    if (!review.review_degraded || review.llm_error) return;
    const reason = review.review_degraded_reason;
    const message = reason === "time_budget"
      ? "This review reached its time budget before the AI pass finished, so it uses deterministic findings and enrichment. Use Moderate or Thorough for a deeper AI pass."
      : reason === "provider"
        ? "The model provider connection failed or was rate limited, so this report uses deterministic findings and enrichment. Retry when the provider recovers."
        : "The AI pass did not finish, so this report uses deterministic findings and enrichment.";
    pushNotification({
      level: "info",
      title: "AI-assisted review was unavailable",
      message,
      key: `review-degraded:${review.id}:${reason || "unknown"}`,
      ...reviewNotificationContext(review),
      actionLabel: "Open review",
    });
  }, [review.id, review.review_degraded, review.review_degraded_reason, review.llm_error]);

  useEffect(() => {
    let active = true;
    getSettings()
      .then((settings) => {
        if (!active) return;
        setAiSettings(settings || null);
      })
      .catch(() => {});
    return () => { active = false; };
  }, [review.id]);

  useEffect(() => {
    const tab = new URLSearchParams(window.location.search).get("tab");
    setActiveTab(draft ? "setup" : (tab || "overview"));
  }, [review.id, review.status, draft]);

  useEffect(() => {
    const openTab = (event) => {
      const tab = event.detail?.tab;
      if (tab) setActiveTab(tab);
    };
    window.addEventListener("helioscan:open-tab", openTab);
    return () => window.removeEventListener("helioscan:open-tab", openTab);
  }, []);

  useEffect(() => {
    if (!review?.id) return;
    const url = new URL(window.location.href);
    if (activeTab && activeTab !== "overview") url.searchParams.set("tab", activeTab);
    else url.searchParams.delete("tab");
    const target = `${url.pathname}${url.search}${url.hash}`;
    window.history.replaceState(
      { ...(window.history.state || {}), view: "review", id: review.id },
      "",
      target,
    );
  }, [activeTab, review.id]);

  const liveFindings = Array.isArray(review.partial?.live_findings) ? review.partial.live_findings : [];
  const liveUnique = [...new Map(liveFindings.map((finding, index) => [finding.id || `live-${index}`, finding])).values()];
  const liveCounts = liveUnique.reduce((counts, finding) => {
    if (!finding?.false_positive && counts[finding?.severity] != null) counts[finding.severity] += 1;
    return counts;
  }, { critical: 0, high: 0, medium: 0, low: 0 });
  const live = queued || running || paused;
  // While a review is in progress, totals from the previous run are stale.
  // Show only findings streamed by the current run.
  const displayCounts = live
    ? (liveUnique.length ? liveCounts : null)
    : (review.counts || (liveUnique.length ? liveCounts : null));
  const totalFindings = displayCounts
    ? (displayCounts.critical || 0) + (displayCounts.high || 0) + (displayCounts.medium || 0) + (displayCounts.low || 0)
    : null;
  const tabs = [];
  if (!draft) {
    tabs.push(["overview", "Overview"]);
    tabs.push(["findings", `Findings${totalFindings ? ` (${totalFindings})` : ""}`]);
    if (review.project_id) tabs.push(["agent", "Project agent"]);
    tabs.push(["vault", "Vault"]);
    tabs.push(["report", "Report"]);
    tabs.push(["downloads", "Downloads"]);
    if (!isIosFamily) tabs.push(["dynamic", "Dynamic verification"]);
    if (isApk) tabs.push(["proxy", hasWeb ? "Device proxy" : "Proxy"]);
    if (isApk) tabs.push(["android-scan", "Android scanning"]);
    if (hasWeb && !isApk) tabs.push(["web-proxy", "Proxy"]);
    if (hasWeb && isApk) tabs.push(["web-proxy", "Web proxy"]);
    if (hasWeb) tabs.push(["web-scan", FEATURES.mobileBackendScan && (isApk || isIos) ? "Backend / Web scan" : "Web scanning"]);
    if (!hasWeb && FEATURES.mobileBackendScan && (isApk || isIos)) tabs.push(["web-scan", "Backend / Web scan"]);
    if (!isIosFamily) tabs.push(["attack-paths", "Attack paths"]);
    tabs.push(["request-map", "Request map"]);
    tabs.push(["urls", "URLs"]);
    if (!isIosFamily) tabs.push(["run-history", "Run history"]);
    tabs.push(["logs", `Logs${review.logs?.length ? ` (${review.logs.length})` : ""}`]);
    if (isApk) tabs.push(["apk-explorer", "APK explorer"]);
    if (isIos) tabs.push(["ios-explorer", "iOS explorer"]);
    {
      tabs.push(["details", "Project details"]);
      tabs.push(["context", "Scan context"]);
    }
  }
  // The uploaded package can be inspected before or after the scan runs.
  if (!tabs.some(([id]) => id === "apk-explorer") && isApk) {
    tabs.push(["apk-explorer", "APK explorer"]);
  }
  if (!tabs.some(([id]) => id === "ios-explorer") && isIos) {
    tabs.push(["ios-explorer", "iOS explorer"]);
  }
  const selectedTab = tabs.some(([id]) => id === activeTab) ? activeTab : (draft ? "setup" : tabs[0]?.[0] || "overview");
  const tabsSignature = tabs.map(([id, label]) => `${id}:${label}`).join("|");
  // Show all tabs only while they fit on one row. When the strip would
  // overflow, switch to the compact section picker instead of a scrollbar.
  useLayoutEffect(() => {
    const nav = projectTabsRef.current;
    const buttons = projectTabButtonsRef.current;
    if (!nav || !buttons) return undefined;
    const measure = () => {
      const style = window.getComputedStyle(nav);
      const padding = (parseFloat(style.paddingLeft) || 0) + (parseFloat(style.paddingRight) || 0);
      const contentWidth = Math.max(buttons.scrollWidth, buttons.getBoundingClientRect().width || 0);
      setCompactTabs(tabsNeedCollapse({
        contentWidth,
        containerWidth: nav.clientWidth,
        horizontalPadding: padding,
      }));
    };
    measure();
    const observer = typeof ResizeObserver === "function" ? new ResizeObserver(measure) : null;
    observer?.observe(nav);
    observer?.observe(buttons);
    window.addEventListener("resize", measure);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [tabsSignature]);
  // Keep the agent panel mounted once opened so an in-flight reply and the
  // optimistic user message survive tab changes.
  useEffect(() => {
    if (selectedTab === "agent") setAgentMounted(true);
  }, [selectedTab]);
  const liveRun = queued || running || paused;
  // Never pair the provider from one run with the model from another. While a
  // run is queued or active, show the selected pair; after it finishes, show
  // the pair that actually ran. Inherited defaults come from the platform
  // default model, not the first cached model in the provider list.
  const {
    providerKey: aiProviderKey,
    providerDisplay: aiProviderDisplay,
    modelLabel: aiModelLabel,
    modelMismatch,
  } = resolveReviewAiDisplay({ review, settings: aiSettings, liveRun });
  // review_mode is the verdict of the last completed run. While a run is in
  // progress, show the mode that run requested instead of the stale verdict.
  // Turbo is deterministic by definition, even before the run record has been
  // updated with review_mode_requested.
  const turboReview = review.scan_speed === "turbo" || review.review_mode_override === "deterministic";
  const displayMode = turboReview
    ? "deterministic"
    : ((liveRun ? (review.review_mode_requested || null) : null) || review.review_mode);
  const reviewAiLabel = displayMode === "deterministic"
    ? "Deterministic"
    : `${aiProviderDisplay || displayMode || "AI"}${aiModelLabel ? ` · ${aiModelLabel}` : ""}`;

  return (
    <section className="review-shell">
      <div className="review-head">
        <div>
          <div className="eyebrow">{finished ? "Review complete" : failed ? "Review failed" : paused ? "Review paused" : draft ? "Project setup" : "Review in progress"}</div>
          <h1>{review.app_name || review.project || review.filename || "Repository review"}</h1>
          <div className="review-meta">
            <Badge tone={finished ? "success" : failed ? "danger" : paused || draft ? "warn" : "neutral"}>{review.status}</Badge>
            {review.android_scan?.status === "running" && <Badge tone="info">Android scan running</Badge>}
                        {review.scan_speed_label && <Badge tone="neutral">{review.scan_speed_label}</Badge>}
            {review.ai_only && <Badge tone="warn">AI only</Badge>}
            {isApk && <Badge tone="info">{String(review.partial?.apk?.format || "apk").toUpperCase()}</Badge>}
            {isIosFamily && <Badge tone="info">{isIosSource ? "iOS source" : "iOS"}</Badge>}
            {review.stack && !isIosFamily && <Badge tone="info">{review.stack}</Badge>}
            <Badge tone={!liveRun && review.review_mode === "deterministic" && review.review_mode_requested !== "deterministic" ? "danger" : "info"}>
              {reviewAiLabel}
            </Badge>
            {review.ai_secret_access && <Badge tone="warn">AI secret access</Badge>}
            {modelMismatch && <Badge tone="danger">Model/provider mismatch</Badge>}
            <span>{formatBytes(review.size_bytes)}</span>
            <span className="mono">{review.id.slice(0, 8)}</span>
            {review.source_sha256 && (
              <span className="mono" title={`Uploaded source SHA-256: ${review.source_sha256}`}>
                sha256:{review.source_sha256.slice(0, 10)}
              </span>
            )}
            {review.facts_reused_from_review_id && <Badge tone="info">Cached facts</Badge>}
          </div>
        </div>
        <div className="review-head-right">
          {versions.length > 1 && (
            <label className="review-version">
              <span className="note">Version</span>
              <select value={review.id} onChange={(event) => onOpenReview(event.target.value)}>
                {versions.map((version) => (
                  <option key={version.id} value={version.id}>
                    {new Date(version.created_at).toLocaleString()} · {version.status}{version.source_sha256 ? ` · ${version.source_sha256.slice(0, 8)}` : ""}
                  </option>
                ))}
              </select>
            </label>
          )}
          <div className="review-actions review-actions-compact">
            {draft && (
              <button type="button" className="primary" onClick={() => onStart(review.id)}>Start scan</button>
            )}
            {(queued || running) && (
              <button type="button" className="secondary" onClick={() => onPause(review.id)}>Pause</button>
            )}
            {(queued || running) && (
              <button type="button" className="secondary" onClick={() => onRestart(review.id)}>Restart</button>
            )}
            {paused && (
              <button type="button" className="primary" onClick={() => onResume(review.id)}>Resume</button>
            )}
            {paused && (
              <button type="button" className="secondary" onClick={() => onRestart(review.id)}>Restart</button>
            )}
            {(queued || running || paused) && (
              <button type="button" className="secondary" onClick={() => onCancel(review.id)}>Stop</button>
            )}
            {failed && (
              <button type="button" className="secondary" onClick={() => onRestart(review.id)}>Retry</button>
            )}
            {cancelled && (
              <button type="button" className="secondary" onClick={() => onRestart(review.id)}>Restart</button>
            )}
            {!draft && finished && !isMobile && (
              <button type="button" className="secondary" onClick={() => setActiveTab("dynamic")}>Run verification</button>
            )}
            {!draft && (finished || failed || cancelled) && (
              <button
                type="button"
                className="secondary"
                title="Run a new review from the retained source"
                onClick={() => onRerun(review.id)}
              >
                New review
              </button>
            )}
            {(draft || finished || failed || cancelled) && (
              <button type="button" className="ghost danger" onClick={() => onDelete(review.id)}>Delete</button>
            )}
          </div>
          <UsagePill usage={review.usage} />
        </div>
      </div>

      {paused && (
        <div className="alert warn">
          <strong>Review paused at {review.resume_from || "the start"}.</strong>
          <p>Resume reuses the extracted workspace and checkpoint. Restart re-runs from the original upload.</p>
          {review.interrupted_count > 0 && (
            <p>This review has been interrupted {review.interrupted_count} time{review.interrupted_count === 1 ? "" : "s"} by worker restarts.</p>
          )}
        </div>
      )}

      {tabs.length > 0 && (
        <nav ref={projectTabsRef} className={`project-tabs${compactTabs ? " compact" : ""}`} aria-label="Project sections">
          <select
            className="project-tabs-select"
            aria-label="Project section"
            value={selectedTab}
            onChange={(event) => setActiveTab(event.target.value)}
          >
            {tabs.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </select>
          <div className="project-tabs-buttons" ref={projectTabButtonsRef} aria-hidden={compactTabs || undefined}>
            {tabs.map(([id, label]) => (
              <button
                key={id}
                type="button"
                tabIndex={compactTabs ? -1 : undefined}
                className={selectedTab === id ? "active" : ""}
                onClick={() => setActiveTab(id)}
              >
                {label}
              </button>
            ))}
          </div>
        </nav>
      )}

      {displayCounts && <SeverityStrip counts={displayCounts} />}
      {!liveRun && review.provenance && <ProvenanceStrip provenance={review.provenance} />}

      {selectedTab === "downloads" && (
        <div className="tab-panel">
          {finished ? (
            <div className="download-bar">
              <span>Downloads</span>
              <a className="primary" href={bundleUrl(review.id)}>Bundle (.zip)</a>
              <a className="secondary" href={reportUrl(review.id)} target="_blank" rel="noreferrer">Report</a>
              <a className="secondary" href={reportUrl(review.id, true)}>HTML</a>
              <a className="secondary" href={findingsUrl(review.id)}>JSON</a>
              <a className="secondary" href={`/api/reviews/${encodeURIComponent(review.id)}/sarif`}>SARIF</a>
              {review.patches_ready && <a className="secondary" href={patchesUrl(review.id)}>Patches</a>}
              {review.pocs_ready && <a className="secondary" href={pocsUrl(review.id)}>PoC pack</a>}
            </div>
          ) : (
            <p className="note">Downloads will be available when the scan completes.</p>
          )}
        </div>
      )}

      {selectedTab === "setup" && (
        <div className="tab-panel">
          <ProjectDetailsPanel review={review} onSave={onMetadataChange} onSaveProject={onSaveProject} onNotify={onNotify} />
          <ContextPanel review={review} onChange={onContextChange} />
          <ProjectSchedulePanel review={review} />
        </div>
      )}

      {selectedTab === "overview" && (
        <div className="tab-panel">
          {review.status === "queued" && review.queue?.worker_online !== false && (
            <div className="alert info">
              <strong>Waiting for a review worker.</strong>
              <p>
                {review.queue?.active
                  ? `${review.queue.active} review${review.queue.active === 1 ? " is" : "s are"} currently active.`
                  : "Another review may be starting."}{" "}
                This review starts automatically when the worker is free.
              </p>
              {review.queue?.pending > 1 && (
                <p>{review.queue.pending - 1} other review{review.queue.pending - 1 === 1 ? " is" : "s are"} waiting ahead.</p>
              )}
            </div>
          )}

          {failed && (
            <div className="alert error">
              <strong>Review failed.</strong>
              <p>{review.error || "An unknown error occurred."}</p>
            </div>
          )}

          {cancelled && (
            <div className="alert info">
              <strong>Review cancelled.</strong>
              <p>The uploaded source is retained for retries until the report expires.</p>
            </div>
          )}

          {review.facts_reused_from_review_id && (
            <div className="alert info">
              <strong>Decompilation and fact finding reused from version {review.facts_reused_from_review_id.slice(0, 8)}.</strong>
              <p>
                The uploaded source SHA-256 ({String(review.source_sha256 || "").slice(0, 16)}…) matches that completed scan. Cached decompiled sources and front-end facts were reused, while deterministic checks and AI analysis ran fresh for this version.
              </p>
            </div>
          )}
          {!review.facts_reused_from_review_id && review.source_compare?.previous_review_id && review.source_compare.same_source === false && (
            <div className="alert info">
              <strong>Uploaded source differs from version {String(review.source_compare.previous_review_id).slice(0, 8)}.</strong>
              <p>
                SHA-256 {String(review.source_compare.previous_source_sha256 || "").slice(0, 12)}… → {String(review.source_sha256 || "").slice(0, 12)}…; {review.status === "completed" ? "this scan analyzed the changed source." : "a fresh scan is required."}
              </p>
            </div>
          )}
          <StatusBar review={review} />
          <StageTimeline review={review} />
          <LiveFacts review={review} />
          {review.logs?.length > 0 && (
            <div className="panel log-preview">
              <div className="preview-head">
                <div>
                  <h3>Recent log output</h3>
                  <span>{review.logs.length} events · newest last</span>
                </div>
                <button type="button" className="secondary" onClick={() => setActiveTab("logs")}>
                  Open full logs
                </button>
              </div>
              <LogPreview logs={review.logs} />
            </div>
          )}
        </div>
      )}

      {review.project_id && agentMounted && (
        <div className="tab-panel" style={selectedTab === "agent" ? undefined : { display: "none" }}>
          <ProjectAgentPanel review={review} onRefresh={onRefresh} onNotify={onNotify} />
        </div>
      )}

      {selectedTab === "findings" && (
        <div className="tab-panel">
          <FindingsPanel
            review={review}
            onMarkFalsePositive={onMarkFalsePositive}
            onBulkMarkFalsePositive={onBulkMarkFalsePositive}
            onFindingChanged={onFindingChanged}
            onOpenApkExplorer={() => setActiveTab("apk-explorer")}
            onRunAndroidModule={isApk && finished ? async (moduleId) => {
              const next = await onAndroidScan(review.id, {
                authorization: true,
                modules: [moduleId],
                allow_state_changing: true,
                device_mode: review.android_scan?.device_mode || undefined,
                use_installed_app: review.android_scan?.use_installed_app,
              });
              return next;
            } : null}
          />
        </div>
      )}

      {selectedTab === "attack-paths" && (
        <div className="tab-panel">
          <AttackPathsPanel review={review} onOpenDevice={onOpenDevice ? () => onOpenDevice(review.id) : null} />
        </div>
      )}

      {selectedTab === "request-map" && (
        <div className="tab-panel">
          <Suspense fallback={<div className="panel"><p className="note">Loading request map…</p></div>}>
            <RequestMapPanel review={review} />
          </Suspense>
        </div>
      )}

      {selectedTab === "urls" && (
        <div className="tab-panel">
          <Suspense fallback={<div className="panel"><p className="note">Loading URLs…</p></div>}>
            <UrlInventoryPanel review={review} />
          </Suspense>
        </div>
      )}

      {selectedTab === "report" && (
        <div className="tab-panel">
          {finished ? (
            <div className="report-frame">
              <iframe
                title="Code review report"
                src={`/api/reviews/${encodeURIComponent(review.id)}/report?v=${encodeURIComponent(review.report_updated_at || review.dynamic?.completed_at || review.completed_at || "")}`}
                sandbox="allow-scripts allow-same-origin"
                referrerPolicy="no-referrer"
              />
            </div>
          ) : (
            <p className="note">The report will appear here when the scan completes.</p>
          )}
        </div>
      )}

      {selectedTab === "dynamic" && (
        <div className="tab-panel">
          {finished ? (
            <DynamicVerificationPanel
              review={review}
              onStart={onVerify}
              onCancel={onCancelVerify}
              canControlRunner={canControlAndroid}
              onOpenDevice={onOpenDevice ? () => onOpenDevice(review.id) : null}
            />
          ) : (
            <p className="note">Dynamic verification becomes available when the scan completes.</p>
          )}
        </div>
      )}

      {selectedTab === "proxy" && isApk && (
        <div className="tab-panel">
          <ProxyPanel review={review} onOpenDevice={onOpenDevice} />
        </div>
      )}

      {selectedTab === "android-scan" && isApk && (
        <div className="tab-panel">
          {finished ? (
            <AndroidScanPanel review={review} onRun={onAndroidScan} onControl={onAndroidScanControl} canControlRunner={canControlAndroid} onOpenDevice={onOpenDevice} />
          ) : (
            <p className="note">Android scanning becomes available when the scan completes.</p>
          )}
        </div>
      )}

      {selectedTab === "web-proxy" && hasWeb && (
        <div className="tab-panel">
          <WebProxyPanel review={review} />
        </div>
      )}

      {selectedTab === "web-scan" && (hasWeb || (FEATURES.mobileBackendScan && (isApk || isIos))) && (
        <div className="tab-panel">
          {finished ? (
            <WebScanPanel review={review} mobileBackend={!hasWeb} onRun={onWebScan} onControl={onWebScanControl} />
          ) : (
            <p className="note">Web scanning becomes available when the scan completes.</p>
          )}
        </div>
      )}

      {selectedTab === "run-history" && (
        <div className="tab-panel">
          <RunHistoryPanel review={review} onOpenTab={setActiveTab} onRefresh={onRefresh} />
        </div>
      )}

      {selectedTab === "apk-explorer" && isApk && (
        <div className="tab-panel">
          <ApkExplorerPanel
            review={review}
            onRunAndroidModule={isApk && finished ? async (moduleId) => {
              const next = await onAndroidScan(review.id, {
                authorization: true,
                modules: [moduleId],
                allow_state_changing: true,
                device_mode: review.android_scan?.device_mode || undefined,
                use_installed_app: review.android_scan?.use_installed_app,
              });
              return next;
            } : null}
          />
        </div>
      )}
      {selectedTab === "ios-explorer" && isIos && (
        <div className="tab-panel">
          <IosExplorerPanel review={review} />
        </div>
      )}

      {selectedTab === "vault" && (
        <div className="tab-panel">
          <VaultPanel
            projectId={null}
            reviewId={review.id}
            currentReviewId={review.id}
            onOpenReview={onOpenReview}
            live={vaultLive}
          />
        </div>
      )}

      {selectedTab === "logs" && (
        <div className="tab-panel">
          <Terminal logs={review.logs} prefs={prefs} />
        </div>
      )}

      {selectedTab === "details" && (
        <div className="tab-panel">
          <ProjectDetailsPanel review={review} onSave={onMetadataChange} onSaveProject={onSaveProject} onNotify={onNotify} />
          <ProjectSchedulePanel review={review} />
        </div>
      )}

      {selectedTab === "context" && (
        <div className="tab-panel">
          <ContextPanel review={review} onChange={onContextChange} />
        </div>
      )}
      <InteractiveTerminal
        scope="review"
        scopeId={review.id}
        title={`${review.app_name || review.project || review.filename || review.id.slice(0, 8)} terminal`}
        subtitle="Project-scoped shell"
        storageKey={`terminal:review:${review.id}`}
      />
    </section>
  );
}

function isChunkLoadError(error) {
  const message = String(error?.message || error || "");
  return /Failed to fetch dynamically imported module|Importing a module script failed|Loading chunk [\w-]+ failed|error loading dynamically imported module/i.test(message);
}

function reloadForNewBundle() {
  // A stale tab keeps hashed chunk names from a previous build. Reload once
  // into the current index; if it still fails, show the error instead of
  // looping.
  try {
    const last = Number(sessionStorage.getItem("helioscan.bundle-reload") || 0);
    if (Date.now() - last < 10000) return false;
    sessionStorage.setItem("helioscan.bundle-reload", String(Date.now()));
  } catch {
    // Storage may be unavailable; a single reload is still safe.
  }
  window.location.reload();
  return true;
}

if (typeof window !== "undefined") {
  window.addEventListener("unhandledrejection", (event) => {
    if (isChunkLoadError(event.reason) && reloadForNewBundle()) event.preventDefault();
  });
  window.addEventListener("error", (event) => {
    if (isChunkLoadError(event.error || event.message) && reloadForNewBundle()) event.preventDefault();
  });
}

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error, info) {
    console.error("Review UI crashed", error, info);
    // Lazy chunks are fetched by hash. After a deploy the old hash is gone;
    // reload into the new bundle instead of showing a fatal error.
    if (isChunkLoadError(error)) reloadForNewBundle();
  }

  render() {
    if (this.state.error) {
      return (
        <div className="panel">
          <div className="eyebrow">Application error</div>
          <h2>Something went wrong while rendering this view.</h2>
          <p className="note">{String(this.state.error?.message || this.state.error)}</p>
          <div className="review-actions">
            <button type="button" className="ghost compact" onClick={() => window.location.reload()}>Reload</button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export default function App() {
  const [review, setReview] = useState(null);
  const [projects, setProjects] = useState([]);
  const [auth, setAuth] = useState(null);
  const [prefs, setPrefs] = useState(loadPreferences);
  const [branding, setBranding] = useState(DEFAULT_BRANDING);
  const [showAdmin, setShowAdmin] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const [showAndroid, setShowAndroid] = useState(false);
  const [showHealth, setShowHealth] = useState(false);
  const [showSchedules, setShowSchedules] = useState(false);
  const [showPlayground, setShowPlayground] = useState(false);
  const [playgroundSessions, setPlaygroundSessions] = useState([]);
  const [playgroundMaxDevices, setPlaygroundMaxDevices] = useState(6);
  const [playgroundOpenIds, setPlaygroundOpenIds] = useState(loadPlaygroundOpenIds);
  const [playgroundLoading, setPlaygroundLoading] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [showCreate, setShowCreate] = useState(false);
  const [showProjects, setShowProjects] = useState(false);
  const [showLibrary, setShowLibrary] = useState(false);
  const [showLogin, setShowLogin] = useState(false);
  const [createDefaults, setCreateDefaults] = useState(null);

  useEffect(() => {
    if ("scrollRestoration" in window.history) window.history.scrollRestoration = "manual";
  }, []);

  useEffect(() => {
    window.scrollTo({ top: 0, left: 0, behavior: "auto" });
  }, [review?.id, showProjects, showCreate, showSettings, showAdmin, showLogin]);
  const [adminUsers, setAdminUsers] = useState([]);
  const [adminProjects, setAdminProjects] = useState([]);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [health, setHealth] = useState(null);
  const [welcome, setWelcome] = useState(false);
  const [workerOfflineDismissed, setWorkerOfflineDismissed] = useState(false);

  useEffect(() => {
    if (health?.worker_online !== false) setWorkerOfflineDismissed(false);
  }, [health?.worker_online]);

  useEffect(() => {
    if (!review || !error) return;
    pushNotification({
      level: "error",
      title: "Action failed",
      message: error,
      key: `app-error:${review.id}:${error}`,
      ...reviewNotificationContext(review),
      actionLabel: "Open review",
    });
  }, [review?.id, error]);

  useEffect(() => {
    if (!review || !notice) return;
    const title = /^scan started/i.test(notice)
      ? "Scan started"
      : /^web scan started/i.test(notice)
        ? "Web scan started"
        : /^android scan started/i.test(notice)
          ? "Android scan started"
          : "Action complete";
    const message = title.endsWith("started")
      ? notice.replace(/^[^:]+:\s*/, "")
      : notice;
    pushNotification({
      level: "success",
      title,
      message,
      key: `app-notice:${review.id}:${notice}`,
      ...reviewNotificationContext(review),
      actionLabel: "Open review",
      tab: title === "Android scan started" ? "android-scan" : title === "Web scan started" ? "web-scan" : "overview",
    });
  }, [review?.id, notice]);
  const OPEN_DEVICES_KEY = "helioscan.openDeviceReviews";
  const LEGACY_OPEN_DEVICE_KEY = "helioscan.openDeviceReview";
  const [openDeviceReviewIds, setOpenDeviceReviewIds] = useState(() => {
    try {
      const raw = localStorage.getItem(OPEN_DEVICES_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) return [...new Set(parsed.map((item) => String(item || "")).filter(Boolean))];
      }
      const legacy = localStorage.getItem(LEGACY_OPEN_DEVICE_KEY);
      return legacy ? [legacy] : [];
    } catch {
      return [];
    }
  });
  const [deviceReviews, setDeviceReviews] = useState({});
  const startedDeviceRef = useRef(new Set());

  const closeOpenDevice = (reviewId) => {
    startedDeviceRef.current.delete(reviewId);
    setOpenDeviceReviewIds((current) => current.filter((id) => id !== reviewId));
    setDeviceReviews((current) => {
      if (!Object.prototype.hasOwnProperty.call(current, reviewId)) return current;
      const next = { ...current };
      delete next[reviewId];
      return next;
    });
  };

  useEffect(() => {
    try {
      if (openDeviceReviewIds.length) localStorage.setItem(OPEN_DEVICES_KEY, JSON.stringify(openDeviceReviewIds));
      else localStorage.removeItem(OPEN_DEVICES_KEY);
      localStorage.removeItem(LEGACY_OPEN_DEVICE_KEY);
    } catch {
      // Storage may be unavailable in hardened modes.
    }
  }, [openDeviceReviewIds]);

  useEffect(() => {
    // Restored windows and newly opened windows both need to claim their own
    // dedicated device. Wait until the review is loaded so a failed fetch
    // cannot start a hidden device with no window.
    for (const reviewId of openDeviceReviewIds) {
      const loaded = review?.id === reviewId || Boolean(deviceReviews[reviewId]);
      if (!loaded || startedDeviceRef.current.has(reviewId)) continue;
      startedDeviceRef.current.add(reviewId);
      startAndroidDevice(reviewId).catch(() => {
        startedDeviceRef.current.delete(reviewId);
      });
    }
  }, [openDeviceReviewIds, review?.id, deviceReviews]);

  useEffect(() => {
    if (!openDeviceReviewIds.length) {
      setDeviceReviews({});
      return undefined;
    }
    let active = true;
    if (review?.id && openDeviceReviewIds.includes(review.id)) {
      setDeviceReviews((current) => (current[review.id] === review ? current : { ...current, [review.id]: review }));
    }
    const missing = openDeviceReviewIds.filter((reviewId) => reviewId !== review?.id && !deviceReviews[reviewId]);
    for (const reviewId of missing) {
      getReview(reviewId)
        .then((next) => {
          if (active && next) setDeviceReviews((current) => ({ ...current, [reviewId]: next }));
        })
        .catch(() => {
          if (active) closeOpenDevice(reviewId);
        });
    }
    return () => { active = false; };
  }, [openDeviceReviewIds, review?.id, review]);

  const loadProjects = () => {
    if (!auth?.authenticated) return;
    getProjects().then(setProjects).catch(() => {});
  };

  function updatePreferences(patch) {
    setPrefs((current) => ({ ...current, ...patch }));
  }

  const resolvedTheme = prefs.theme === "light" ? "light" : "dark";
  const nextThemePreference = cycleThemePreference(resolvedTheme);
  const themeToggleLabel = `Switch to ${nextThemePreference} mode`;

  useEffect(() => {
    try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(prefs)); } catch { /* ignore */ }
  }, [prefs]);

  const loadPlaygroundSessions = () => {
    setPlaygroundLoading(true);
    return listPlaygroundDevices()
      .then((data) => {
        setPlaygroundSessions(Array.isArray(data?.sessions) ? data.sessions : []);
        setPlaygroundMaxDevices(Number(data?.max_devices) || 6);
      })
      .catch(() => {})
      .finally(() => setPlaygroundLoading(false));
  };

  const togglePlaygroundOpen = (id) => {
    setPlaygroundOpenIds((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const loadHealth = () => {
    // Operational details require a session. Fall back to liveness so the
    // login screen still shows a useful status.
    fetch("/api/health/details")
      .then((response) => (response.ok ? response.json() : fetch("/api/health").then((r) => r.json())))
      .then(setHealth)
      .catch(() => {});
  };

  const loadBranding = () => {
    getBranding().then((next) => setBranding({ ...DEFAULT_BRANDING, ...next })).catch(() => {});
  };

  const previewBranding = useCallback((next) => {
    setBranding((current) => ({ ...current, ...next }));
  }, []);

  const restoreBranding = useCallback(() => {
    getBranding().then((next) => setBranding({ ...DEFAULT_BRANDING, ...next })).catch(() => {});
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    if (branding.primary_color) {
      root.style.setProperty("--blue", branding.primary_color);
      root.style.setProperty("--blue-dark", branding.primary_color);
      // Keep a slightly darker companion for contrast on buttons/links.
      try {
        const hex = String(branding.primary_color).replace("#", "");
        if (/^[0-9a-fA-F]{6}$/.test(hex)) {
          const r = Math.max(0, Math.round(parseInt(hex.slice(0, 2), 16) * 0.78));
          const g = Math.max(0, Math.round(parseInt(hex.slice(2, 4), 16) * 0.78));
          const b = Math.max(0, Math.round(parseInt(hex.slice(4, 6), 16) * 0.78));
          root.style.setProperty("--blue-dark", `#${r.toString(16).padStart(2, "0")}${g.toString(16).padStart(2, "0")}${b.toString(16).padStart(2, "0")}`);
        }
      } catch { /* keep primary as blue-dark fallback */ }
    }
    if (branding.accent_color) root.style.setProperty("--green", branding.accent_color);
    if (branding.brand_name) document.title = branding.brand_name;
    if (branding.logo_url) {
      let icon = document.querySelector('link[rel="icon"]');
      if (!icon) {
        icon = document.createElement("link");
        icon.rel = "icon";
        document.head.appendChild(icon);
      }
      icon.href = branding.logo_url;
    }
  }, [branding]);

  useEffect(() => {
    const resolved = prefs.theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = resolved;
    document.documentElement.style.colorScheme = resolved;
  }, [prefs.theme]);

  const loadAdmin = async () => {
    if (auth?.user?.role !== "admin") return;
    try {
      const [users, allProjects] = await Promise.all([
        getAdminUsers(),
        getAdminProjects(),
      ]);
      setAdminUsers(users);
      setAdminProjects(allProjects);
    } catch (adminError) {
      setError(adminError.message);
    }
  };

  async function refreshAuth() {
    try {
      setAuth(await getAuth());
    } catch {
      // Keep the current auth state.
    }
  }

  useEffect(() => {
    loadHealth();
    loadBranding();
    const timer = setInterval(loadHealth, 10000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    if (!showPlayground && playgroundOpenIds.size === 0) return undefined;
    loadPlaygroundSessions();
    const timer = setInterval(loadPlaygroundSessions, 5000);
    return () => clearInterval(timer);
  }, [showPlayground, playgroundOpenIds.size]);

  useEffect(() => {
    try {
      localStorage.setItem(PLAYGROUND_OPEN_KEY, JSON.stringify([...playgroundOpenIds]));
    } catch {
      // Browser storage can be unavailable in hardened modes.
    }
  }, [playgroundOpenIds]);

  useEffect(() => {
    let cancelled = false;
    let retryTimer = null;
    const check = () => {
      getAuth()
        .then((status) => {
          if (cancelled) return;
          setAuth(status);
          if (status.authenticated) loadProjects();
        })
        .catch((error) => {
          if (cancelled) return;
          // Only a real 401 is a logout. A 429, a restarting API, or a
          // transient proxy failure must not clear an existing session.
          if (error?.status === 401) {
            setAuth({ authenticated: false, enabled: true });
            return;
          }
          retryTimer = setTimeout(check, error?.status === 429 ? 5000 : 3000);
        });
    };
    check();
    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
    };
  }, []);

  useEffect(() => {
    async function onPop(event) {
      const state = event.state || {};
      setShowSettings(false);
      setShowAdmin(false);
      setShowProjects(false);
      setShowLogin(false);
      setError("");
      setNotice("");
      if (state.view === "review" && state.id) {
        await openReview(state.id, { push: false });
      } else if (state.view === "login") {
        setReview(null);
        setShowCreate(false);
        setShowLogin(true);
      } else if (state.view === "create") {
        setReview(null);
        if (auth?.authenticated) {
          setShowCreate(true);
        } else {
          setShowLogin(true);
        }
      } else if (state.view === "projects") {
        setReview(null);
        setShowCreate(false);
        if (auth?.authenticated) {
          setShowProjects(true);
          loadProjects();
        }
      } else if (state.view === "library") {
        setReview(null);
        setShowCreate(false);
        setShowProjects(false);
        if (auth?.authenticated) setShowLibrary(true);
      } else if (state.view === "vault") {
        setReview(null);
        setShowCreate(false);
        if (auth?.authenticated) {
          setShowProjects(true);
          loadProjects();
        }
      } else {
        setReview(null);
        setShowCreate(false);
      }
    }
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [auth?.authenticated]);

  useEffect(() => {
    if (!auth) return;
    const state = window.history.state || {};
    const hash = window.location.hash;
    if (state.view === "review" && state.id) {
      getReview(state.id)
        .then((next) => { setReview(next); setShowCreate(false); setShowLogin(false); })
        .catch(() => {
          setReview(null);
          window.history.replaceState({ view: "home" }, "", "#dashboard");
        });
      return;
    }
    if (state.view === "create") {
      if (!auth.authenticated) {
        setShowLogin(true);
        return;
      }
      setReview(null);
      setShowCreate(true);
      return;
    }
    if (state.view === "projects") {
      if (!auth.authenticated) return;
      setReview(null);
      setShowCreate(false);
      setShowProjects(true);
      loadProjects();
      return;
    }
    if (state.view === "library" || hash === "#library") {
      if (!auth.authenticated) return;
      setReview(null);
      setShowCreate(false);
      setShowProjects(false);
      setShowLibrary(true);
      return;
    }
    if (state.view === "vault" || hash === "#vault") {
      if (!auth.authenticated) return;
      setReview(null);
      setShowCreate(false);
      setShowProjects(true);
      loadProjects();
      window.history.replaceState({ view: "projects" }, "", "#projects");
      return;
    }
    if (state.view === "home") return;
    if (hash.startsWith("#review/")) {
      const id = decodeURIComponent(hash.slice("#review/".length));
      getReview(id)
        .then((next) => {
          setReview(next);
          setShowCreate(false);
          setShowLogin(false);
          window.history.replaceState({ view: "review", id }, "", `${window.location.pathname}${window.location.search}${hash}`);
        })
        .catch(() => {
          setReview(null);
          window.history.replaceState({ view: "home" }, "", "#dashboard");
        });
    } else if (hash === "#new-project") {
      if (!auth.authenticated) {
        setShowLogin(true);
        window.history.replaceState({ view: "login" }, "", "#login");
        return;
      }
      setReview(null);
      setShowCreate(true);
      window.history.replaceState({ view: "create" }, "", hash);
    } else if (hash === "#projects") {
      if (!auth.authenticated) {
        window.history.replaceState({ view: "home" }, "", "#dashboard");
        return;
      }
      setReview(null);
      setShowCreate(false);
      setShowProjects(true);
      loadProjects();
      window.history.replaceState({ view: "projects" }, "", hash);
    } else if (hash === "#login") {
      setReview(null);
      setShowLogin(true);
      window.history.replaceState({ view: "login" }, "", hash);
    } else {
      window.history.replaceState({ view: "home" }, "", "#dashboard");
    }
  }, [auth?.authenticated]);

  useEffect(() => {
    if (review?.status === "completed" || review?.status === "failed" || review?.status === "cancelled") {
      loadProjects();
    }
  }, [review?.status]);

  useEffect(() => {
    if (!auth?.authenticated || review) return undefined;
    const timer = setInterval(loadProjects, 5000);
    return () => clearInterval(timer);
  }, [auth?.authenticated, review?.id]);

  useEffect(() => {
    if (!review?.id) return undefined;
    let active = true;
    let timer = null;
    const tick = async () => {
      let next = null;
      try {
        next = await getReview(review.id);
        if (active) setReview(next);
      } catch (pollError) {
        // A deleted or expired review cannot recover. Stop polling instead of
        // leaving the page on a stale spinner forever.
        if (pollError?.status === 404 && active) {
          setReview(null);
          setError("This review no longer exists. It may have expired or been deleted.");
          window.history.replaceState({ view: "home" }, "", "#dashboard");
        }
      }
      if (!active) return;
      const busyState = next && (
        ["queued", "running"].includes(next.status)
        || ["queued", "running"].includes(next.dynamic?.status)
        || ["queued", "running"].includes(next.android_scan?.status)
      );
      // Keep a slow heartbeat after completion so an external rerun or requeue
      // updates the banner and actions instead of leaving a stale "complete".
      // While a scan is running, fetch updates quickly enough that live
      // findings appear as the worker emits them. Deterministic findings can
      // all be discovered inside a sub-second window, so a 1.5s poll often
      // returned them in one batch after the pass had already finished.
      timer = setTimeout(tick, busyState ? 300 : 8000);
    };
    tick();
    return () => { active = false; if (timer) clearTimeout(timer); };
  }, [review?.id]);

  async function refreshReview(id = review?.id) {
    if (!id) return null;
    const next = await getReview(id);
    setReview(next);
    return next;
  }

  async function startReview(payload) {
    if (payload?.error) {
      setError(payload.error.message || String(payload.error));
      setBusy(false);
      return;
    }
    setError("");
    setNotice("");
    setBusy(true);
    setProgress(0);
    try {
      const next = await uploadReview(payload, setProgress);
      setReview(next);
      setShowCreate(false);
      window.history.pushState({ view: "review", id: next.id }, "", `#review/${next.id}`);
      const notices = [];
      if (payload.skipped) {
        notices.push(`${payload.skipped} ignored or sensitive paths were skipped; captured sensitive artifacts are encrypted in the Vault.`);
      }
      if (payload.schedule && next.project_id) {
        try {
          await createSchedule({
            name: `${payload.app_name || next.project || "Project"} schedule`,
            project_id: next.project_id,
            source_type: "project",
            source_review_id: null,
            cadence: payload.schedule.cadence,
            interval_minutes: payload.schedule.interval_minutes,
            time_of_day: payload.schedule.time_of_day,
            days_of_week: payload.schedule.days_of_week,
            timezone: payload.schedule.timezone,
            scan_speed: payload.scan_speed || next.scan_speed || "deep",
            ai_only: Boolean(payload.ai_only),
            ai_provider: payload.schedule.ai_provider || next.ai_provider || "",
            ai_model: payload.schedule.ai_model || next.ai_model || "",
            context_note: payload.contextNote || "",
          });
          notices.push("Schedule enabled for this project.");
        } catch (scheduleError) {
          setError(`Review created, but the schedule could not be created: ${scheduleError.message}`);
        }
      }
      if (notices.length) setNotice(notices.join(" "));
    } catch (startError) {
      setError(startError.message || String(startError));
    } finally {
      setBusy(false);
    }
  }

  async function cancel(id) {
    try { await cancelReview(id); } catch (cancelError) { setError(cancelError.message); }
  }

  async function pause(id) {
    try {
      const next = await pauseReview(id);
      setReview(next);
      setError("");
      setNotice("Pause requested. The worker will stop at the current checkpoint.");
    } catch (pauseError) {
      setError(pauseError.message || "Could not pause the review.");
    }
  }

  async function resume(id) {
    try {
      const next = await resumeReview(id);
      setReview(next);
      setError("");
      setNotice("Review queued to resume from its checkpoint.");
    } catch (resumeError) {
      setError(resumeError.message || "Could not resume the review.");
    }
  }

  async function restart(id) {
    try {
      const next = await restartReview(id);
      setReview(next);
      setError("");
      setNotice(next.status === "running"
        ? "Restart requested. The worker will stop the current run and start again."
        : "Review queued to restart from the original upload.");
    } catch (restartError) {
      setError(restartError.message || "Could not restart the review.");
    }
  }

  async function rerun(id) {
    try {
      const next = await rerunReview(id);
      setReview(next);
      setShowCreate(false);
      setError("");
      setNotice(next.facts_reused_from_review_id
        ? `New review started with cached decompilation and facts from version ${String(next.facts_reused_from_review_id).slice(0, 8)}; vulnerability analysis runs fresh.`
        : "New review started from the retained source.");
      window.history.pushState({ view: "review", id: next.id }, "", `#review/${next.id}`);
      loadProjects();
    } catch (rerunError) {
      if (rerunError.status === 409) {
        setNotice("");
        setError(`${rerunError.message} Use New review to upload the source again.`);
      } else {
        setError(rerunError.message || "Could not start a new review from this source.");
      }
    }
  }

  async function changeContext(id, contextNote) {
    try {
      const next = await updateReviewContext(id, contextNote);
      setReview(next);
      setError("");
      setNotice("Scan context updated.");
    } catch (contextError) {
      setError(contextError.message || "Could not update the scan context.");
    }
  }

  async function start(id) {
    try {
      const next = await startScan(id);
      setReview(next);
      setError("");
      const scanName = next?.app_name || next?.project || next?.filename || "review";
      setNotice(next?.facts_reused_from_review_id
        ? `Scan started for ${scanName} with cached decompilation and facts; vulnerability analysis runs fresh.`
        : `Scan started: ${scanName}`);
    } catch (startError) {
      setError(startError.message || "Could not start the scan.");
    }
  }

  async function saveMetadata(id, patch, options = {}) {
    try {
      const next = await updateReviewMetadata(id, patch);
      setReview(next);
      setError("");
      if (!options.silent) setNotice("Project details saved.");
      return next;
    } catch (metadataError) {
      setError(metadataError.message || "Could not save project details.");
      throw metadataError;
    }
  }

  async function runWebScan(id, payload) {
    try {
      const next = await startWebScan(id, payload);
      setReview(next);
      setError("");
      const scanName = next?.app_name || next?.project || next?.filename || "review";
      setNotice(`Web scan started: ${scanName}`);
      return next;
    } catch (runError) {
      setError(runError.message || "Could not start the web scan.");
      throw runError;
    }
  }

  async function controlWebScan(id, action) {
    try {
      const fn = action === "pause" ? pauseWebScan
        : action === "resume" ? resumeWebScan
          : action === "cancel" ? cancelWebScan
            : restartWebScan;
      const next = await fn(id);
      setReview(next);
      setError("");
      setNotice(`Web scan ${action === "cancel" ? "stopped" : action}.`);
      return next;
    } catch (controlError) {
      setError(controlError.message || `Could not ${action} the web scan.`);
      throw controlError;
    }
  }

  async function saveProjectSettings(id, settings, options = {}) {
    try {
      const project = await updateProjectSettings(id, settings);
      setReview((current) => current ? {
        ...current,
        ...(project.name ? { project: project.name } : {}),
        project_scan_speed: project.scan_speed,
        project_ai_only: project.ai_only,
        project_allow_data_mutations: Boolean(project.allow_data_mutations),
        project_allow_ai_credentials_and_secrets: Boolean(project.allow_ai_credentials_and_secrets),
      } : current);
      if (!options.silent) setNotice("Project defaults saved.");
      loadProjects();
      return project;
    } catch (settingsError) {
      setError(settingsError.message || "Could not save project settings.");
      return null;
    }
  }

  async function markFalsePositive(id, findingId, falsePositive, reason = "") {
    try {
      const next = await markFindingFalsePositive(id, findingId, falsePositive, reason);
      setReview(next);
      setError("");
      setNotice(falsePositive
        ? `Finding ${findingId} marked as a false positive.`
        : `Finding ${findingId} restored.`);
    } catch (markError) {
      setError(markError.message || "Could not update the finding.");
    }
  }

  async function markManyFalsePositive(id, findingIds, falsePositive, reason = "") {
    try {
      const next = await markFindingsFalsePositive(id, findingIds, falsePositive, reason);
      setReview(next);
      setError("");
      setNotice(falsePositive
        ? `${findingIds.length} findings marked as false positives.`
        : `${findingIds.length} findings restored.`);
    } catch (markError) {
      setError(markError.message || "Could not update the findings.");
    }
  }

  function findingChanged(next) {
    if (!next) return;
    setReview(next);
    setError("");
    setNotice("Finding updated.");
  }

  async function verify(id, payload) {
    // The page can be open while a review is requeued or rerun elsewhere. Refresh
    // before asking the API so the banner and the action agree with the server.
    const current = await getReview(id).catch(() => null);
    if (current) setReview(current);
    if (current && current.status !== "completed") {
      const status = current.status || "unknown";
      throw new Error(
        ["queued", "running"].includes(status)
          ? `This review is ${status} again. Wait for it to finish before starting dynamic verification.`
          : `Dynamic verification requires a completed review (current status: ${status}).`,
      );
    }
    const next = await startVerification(id, payload);
    setReview(next);
    setError("");
    setNotice("Dynamic verification started.");
  }

  async function androidScan(id, payload) {
    const next = await runAndroidScan(id, payload);
    setReview(next);
    setError("");
    const scanName = next?.app_name || next?.project || next?.filename || "review";
    setNotice(`Android scan started: ${scanName}`);
    const modules = Array.isArray(payload?.modules) ? payload.modules : [];
    void addReviewActivity(id, {
      kind: "module",
      label: modules.length === 1 ? `Module ${modules[0]}` : `Android scan (${modules.length || "default"} modules)`,
      command: `modules ${modules.join(",") || "default"}${payload?.allow_state_changing ? " --state-changing" : ""}`,
      stdout: JSON.stringify({ modules, allow_state_changing: Boolean(payload?.allow_state_changing), status: next?.android_scan?.status || null }, null, 2),
      status: next?.android_scan?.status || "running",
    }).catch(() => {});
    void (async () => {
      for (let attempt = 0; attempt < 360; attempt += 1) {
        await new Promise((resolve) => setTimeout(resolve, 5000));
        let current;
        try { current = await getReview(id); } catch { continue; }
        const scan = current?.android_scan || null;
        const status = scan?.status;
        if (!status || ["running", "queued"].includes(status)) continue;
        if (status === "paused") continue;
        await addReviewActivity(id, {
          kind: "module",
          label: "Android scan result",
          command: `modules ${modules.join(",") || "default"}`,
          stdout: JSON.stringify({
            status,
            counts: scan.counts || null,
            modules: Array.isArray(scan.modules)
              ? scan.modules.map((module) => ({ id: module.id, status: module.status, reason: module.reason || null }))
              : [],
          }, null, 2),
          status,
        }).catch(() => {});
        break;
      }
    })();
    return next;
  }

  async function androidScanControl(id, action, payload = {}) {
    const handlers = {
      pause: pauseAndroidScan,
      resume: resumeAndroidScan,
      cancel: cancelAndroidScan,
      restart: restartAndroidScan,
    };
    const handler = handlers[action];
    if (!handler) throw new Error(`Unknown Android scan action: ${action}`);
    const next = await handler(id, payload);
    setReview(next);
    setError("");
    setNotice(`Android scan ${action} requested.`);
  }

  async function cancelVerify(id) {
    try {
      await cancelVerification(id);
    } catch (cancelError) {
      setError(cancelError.message);
    }
  }

  async function remove(id) {
    const deleted = review?.id === id ? review : null;
    const projectId = deleted?.project_id || null;
    try {
      const response = await fetch(`/api/reviews/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (response.status === 204) {
        const project = projects.find((item) => item.id === projectId);
        const next = (project?.reviews || [])
          .filter((item) => item.id !== id)
          .sort((a, b) => projectTimestamp(b) - projectTimestamp(a))[0];
        if (next?.id) {
          try {
            const nextReview = await getReview(next.id);
            setReview(nextReview);
            setShowCreate(false);
            setShowProjects(false);
            setShowSettings(false);
            setShowAdmin(false);
            setShowLogin(false);
            setError("");
            window.history.pushState({ view: "review", id: next.id }, "", `${window.location.pathname}#review/${next.id}`);
            loadProjects();
            return;
          } catch {
            // Fall through to the project list if the sibling review is gone.
          }
        }
        goProjects();
        return;
      }
      let body = null;
      try { body = await response.json(); } catch { /* ignore */ }
      setError(body?.error || "Could not delete the review yet.");
    } catch (deleteError) {
      setError(deleteError.message);
    }
  }

  async function openReview(id, { push = true, tab = null } = {}) {
    try {
      const next = await getReview(id);
      setReview(next);
      setShowCreate(false);
      setShowProjects(false);
      setShowLibrary(false);
      setShowSettings(false);
      setShowAdmin(false);
      setShowLogin(false);
      setError("");
      if (push) {
        const url = new URL(window.location.href);
        if (tab) url.searchParams.set("tab", tab);
        else url.searchParams.delete("tab");
        window.history.pushState({ view: "review", id }, "", `${url.pathname}${url.search}#review/${id}`);
      }
      if (tab) {
        window.setTimeout(() => {
          window.dispatchEvent(new CustomEvent("helioscan:open-tab", { detail: { tab } }));
        }, 50);
      }
    } catch (openError) {
      setError(openError.message);
    }
  }

  function openCreate(project = null, { push = true } = {}) {
    setShowPlayground(false);
    setShowLibrary(false);
    setShowProjects(false);
    setShowSettings(false);
    setShowAdmin(false);
    if (!auth?.authenticated) {
      setReview(null);
      setShowLogin(true);
      if (push) window.history.pushState({ view: "login" }, "", `${window.location.pathname}#login`);
      return;
    }
    setReview(null);
    setShowCreate(true);
    setCreateDefaults(project ? {
      project_id: project.id,
      scan_speed: project.scan_speed || "fast",
      ai_only: Boolean(project.ai_only),
    } : null);
    setShowProjects(false);
    setShowSettings(false);
    setShowAdmin(false);
    setError("");
    setNotice("");
    if (push) window.history.pushState({ view: "create" }, "", `${window.location.pathname}#new-project`);
  }

  async function handleLogin(email, password) {
    await login(email, password);
    const status = await getAuth();
    setAuth(status);
    setShowLogin(false);
    loadProjects();
  }

  async function handleSetup(form) {
    await setupAdmin(form);
    const status = await getAuth();
    setAuth(status);
    setWelcome(true);
    loadProjects();
  }

  async function handleLogout() {
    try { await logoutApi(); } catch { /* ignore */ }
    setAuth({ needs_setup: false, authenticated: false, user: null });
    setProjects([]);
    setReview(null);
    setShowAdmin(false);
    setShowProjects(false);
    setShowCreate(false);
    setShowSettings(false);
    setShowLogin(false);
  }

  function goHome({ focusUpload = false, push = true } = {}) {
    setShowPlayground(false);
    setReview(null);
    setShowCreate(false);
    setShowProjects(false);
    setShowLibrary(false);
    setShowSettings(false);
    setShowLogin(false);
    setError("");
    setNotice("");
    loadProjects();
    if (push) window.history.pushState({ view: "home" }, "", `${window.location.pathname}#dashboard`);
    window.scrollTo({ top: 0, behavior: "smooth" });
    if (focusUpload) {
      window.setTimeout(() => document.getElementById("drop-zone")?.scrollIntoView({ behavior: "smooth", block: "center" }), 80);
    }
  }

  function goProjects({ push = true } = {}) {
    setShowPlayground(false);
    setReview(null);
    setShowCreate(false);
    setShowSettings(false);
    setShowAdmin(false);
    setShowLogin(false);
    setShowProjects(true);
    setShowLibrary(false);
    setError("");
    setNotice("");
    loadProjects();
    if (push) window.history.pushState({ view: "projects" }, "", `${window.location.pathname}#projects`);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  function goLibrary({ push = true } = {}) {
    setShowPlayground(false);
    setReview(null);
    setShowCreate(false);
    setShowProjects(false);
    setShowSettings(false);
    setShowAdmin(false);
    setShowAndroid(false);
    setShowHealth(false);
    setShowSchedules(false);
    setShowLogin(false);
    setShowLibrary(true);
    setError("");
    setNotice("");
    if (push) window.history.pushState({ view: "library" }, "", `${window.location.pathname}#library`);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }


  function openDevice(reviewId) {
    if (!reviewId) return;
    try {
      window.dispatchEvent(new CustomEvent("helioscan:restore-device-window", { detail: { reviewId } }));
    } catch {
      // CustomEvent may be unavailable in hardened environments.
    }
    setOpenDeviceReviewIds((current) => (current.includes(reviewId) ? current : [...current, reviewId]));
  }

  async function shareProject(projectId, email) {
    try {
      await addProjectMember(projectId, email);
      await loadProjects();
      await loadAdmin();
    } catch (shareError) {
      setError(shareError.message);
      throw shareError;
    }
  }

  async function removeProject(projectId) {
    const snapshot = projects;
    // Projects/delete is a multi-step server cleanup. Remove the card or row
    // immediately and roll it back if the request fails.
    setProjects((current) => current.filter((project) => project.id !== projectId));
    try {
      await deleteProject(projectId);
      await loadProjects();
      await loadAdmin();
    } catch (deleteError) {
      setProjects(snapshot);
      const message = deleteError.message || "Could not delete the project.";
      setError(message);
      pushNotification({ level: "error", title: "Delete project", message, key: `project-delete:${projectId}:${message}` });
    }
  }

  return (
    <div className="app">
      <a
        className="github-corner"
        href="https://github.com/dievus/helio-scan"
        target="_blank"
        rel="noreferrer"
        aria-label="HelioScan on GitHub"
        title="HelioScan on GitHub"
      >
        <SocialIcon name="github" />
      </a>
      <header className="topbar">
        <button type="button" className="brand brand-button" onClick={() => goHome()} aria-label="Go to dashboard">
          <BrandMark branding={branding} />
          <div>
            <strong>{branding.brand_name}</strong>
            <span>{branding.tagline}</span>
          </div>
        </button>
        {auth?.authenticated && (
          <nav className="app-nav" aria-label="Main navigation">
            <button type="button" className={!review && !showCreate && !showProjects && !showLibrary && !showSettings && !showAdmin && !showAndroid && !showHealth && !showSchedules && !showPlayground ? "active" : ""} onClick={() => goHome()}>Dashboard</button>
            <button type="button" className={showProjects ? "active" : ""} onClick={() => goProjects()}>Projects</button>
            <button type="button" className={showLibrary ? "active" : ""} onClick={() => goLibrary()}>Library</button>
            <button type="button" className={showCreate ? "active" : ""} onClick={() => openCreate()}>New review</button>
            <button type="button" className={showSettings ? "active" : ""} onClick={() => { setReview(null); setShowCreate(false); setShowProjects(false); setShowLibrary(false); setShowAdmin(false); setShowAndroid(false); setShowPlayground(false); setShowHealth(false); setShowSchedules(false); setShowSettings(true); }}>Settings</button>
            {(auth.user.role === "admin" || auth.user.permissions?.includes("infrastructure")) && (
              <>
                <button type="button" className={showAndroid ? "active" : ""} onClick={() => { setShowProjects(false); setShowLibrary(false); setShowAdmin(false); setShowSettings(false); setShowPlayground(false); setShowHealth(false); setShowAndroid(true); }}>Infrastructure</button>
                <button type="button" className={showHealth ? "active" : ""} onClick={() => { setShowProjects(false); setShowLibrary(false); setShowAdmin(false); setShowSettings(false); setShowPlayground(false); setShowAndroid(false); setShowSchedules(false); setShowHealth(true); }}>Health</button>
                <button type="button" className={showSchedules ? "active" : ""} onClick={() => { setShowProjects(false); setShowLibrary(false); setShowAdmin(false); setShowSettings(false); setShowPlayground(false); setShowAndroid(false); setShowHealth(false); setShowSchedules(true); }}>Schedules</button>
              </>
            )}
            {(auth.user.role === "admin" || auth.user.permissions?.includes("infrastructure")) && (
              <button type="button" className={showPlayground ? "active" : ""} onClick={() => { setShowProjects(false); setShowLibrary(false); setShowAdmin(false); setShowSettings(false); setShowAndroid(false); setShowPlayground(true); }}>Playground</button>
            )}
          </nav>
        )}
        <div className="topbar-right">
          <button
            type="button"
            className="ghost compact theme-toggle"
            onClick={() => updatePreferences({ theme: nextThemePreference })}
            aria-label={themeToggleLabel}
            title={themeToggleLabel}
          >
            <ThemeIcon theme={resolvedTheme} />
          </button>
          {auth?.authenticated && <NotificationBell onOpenReview={(id, tab) => openReview(id, { tab })} onOpenProject={() => goProjects()} />}
          <button type="button" className="ghost compact topbar-help" onClick={() => setShowHelp(true)}>Help</button>
          {!auth?.authenticated && !auth?.needs_setup && (
            <button type="button" className="ghost topbar-signin" onClick={() => setShowLogin(true)}>Sign in</button>
          )}
          {auth?.authenticated && (
            <span className="user-chip">{auth.user.name} · {auth.user.role_name || auth.user.role}</span>
          )}
          {auth?.authenticated && (
            <button type="button" className="ghost" onClick={handleLogout}>Sign out</button>
          )}
        </div>
      </header>

      <main>
        <ErrorBoundary>
        {auth === null && <div className="panel">Checking access...</div>}
        {auth?.needs_setup && <SetupPanel onSetup={handleSetup} branding={branding} />}
        {auth && !auth.needs_setup && !auth.authenticated && (
          <LoginPanel onLogin={handleLogin} branding={branding} />
        )}
        {auth?.authenticated && health?.worker_online === false && health?.queued > 0 && !workerOfflineDismissed && (
          <div className="alert error">
            <strong>The review worker is offline.</strong>{" "}
            {health.queued} review{health.queued === 1 ? " is" : "s are"} queued. Start the worker with{" "}
            <code>docker compose up -d worker</code>, then check the worker logs.{" "}
            <button type="button" className="ghost compact" onClick={() => setWorkerOfflineDismissed(true)}>Dismiss</button>
          </div>
        )}
        {auth?.authenticated && welcome && (
          <div className="alert info setup-welcome">
            <strong>Workspace ready.</strong>{" "}
            Create users and configure AI in Settings, then start a review.
            <button type="button" className="ghost compact" onClick={() => setWelcome(false)}>Dismiss</button>
          </div>
        )}
        {auth?.authenticated && (
          review ? (
            <ReviewView
              review={review}
              prefs={prefs}
              canControlAndroid={auth?.user?.role === "admin" || auth?.user?.permissions?.includes("infrastructure")}
              onDashboard={() => goHome()}
              onRerun={rerun}
              onNewProject={() => openCreate()}
              onCancel={cancel}
              onPause={pause}
              onResume={resume}
              onRestart={restart}
              onStart={start}
              onContextChange={changeContext}
              onMetadataChange={saveMetadata}
              onSaveProject={saveProjectSettings}
              onNotify={setNotice}
              onOpenDevice={openDevice}
              onMarkFalsePositive={markFalsePositive}
              onBulkMarkFalsePositive={markManyFalsePositive}
              onFindingChanged={findingChanged}
              onDelete={remove}
              onVerify={verify}
              onCancelVerify={cancelVerify}
              onAndroidScan={androidScan}
              onAndroidScanControl={androidScanControl}
              onWebScan={runWebScan}
              onWebScanControl={controlWebScan}
              onOpenReview={openReview}
              onRefresh={() => refreshReview(review.id)}
            />
          ) : showCreate ? (
            <ProjectCreatePanel
              onCreate={startReview}
              onBack={() => goHome()}
              busy={busy}
              progress={progress}
              error={error}
              notice={notice}
              defaultScanSpeed={health?.llm ? "fast" : "turbo"}
              defaults={createDefaults}
            />
          ) : showProjects ? (
            projects.length ? (
              <ProjectsPage
                projects={projects}
                onOpen={openReview}
                onNewReview={(project) => openCreate(project)}
                user={auth.user}
                onShare={shareProject}
                onDeleteProject={removeProject}
              />
            ) : (
              <div className="history-empty">No projects yet. Create one with New review.</div>
            )
          ) : showSettings ? (
            <SettingsPage
              user={auth.user}
              prefs={prefs}
              branding={branding}
              defaultBranding={DEFAULT_BRANDING}
              onChange={updatePreferences}
              onClose={() => setShowSettings(false)}
              onGlobalSaved={() => { loadHealth(); loadBranding(); }}
              onSignedOut={handleLogout}
              onBrandingPreview={previewBranding}
              onBrandingPreviewEnd={restoreBranding}
            />
          ) : showLibrary ? (
            <Suspense fallback={<div className="panel">Loading library…</div>}>
              <LibraryPageLazy role={auth.user.role} permissions={auth.user.permissions || []} />
            </Suspense>
          ) : (
            <DashboardPanel
              onNewReview={() => openCreate()}
              onOpen={openReview}
              onOpenProjects={goProjects}
            />
          )
        )}
        {showSchedules && auth?.authenticated && !showSettings && !showProjects && !showPlayground && !showAdmin && !showAndroid && !showHealth && (
          <div
            className="admin-overlay"
            role="dialog"
            aria-modal="true"
            onMouseDown={(event) => { if (event.target === event.currentTarget) setShowSchedules(false); }}
          >
            <div className="admin-panel">
              <SchedulesPage onClose={() => setShowSchedules(false)} />
            </div>
          </div>
        )}
        {showHealth && (auth?.user?.role === "admin" || auth?.user?.permissions?.includes("infrastructure")) && !showSettings && !showProjects && !showPlayground && !showAdmin && !showAndroid && (
          <div
            className="admin-overlay"
            role="dialog"
            aria-modal="true"
            onMouseDown={(event) => { if (event.target === event.currentTarget) setShowHealth(false); }}
          >
            <div className="admin-panel">
              <SystemHealthPage onClose={() => setShowHealth(false)} />
            </div>
          </div>
        )}
        {showAndroid && (auth?.user?.role === "admin" || auth?.user?.permissions?.includes("infrastructure")) && (
          <div
            className="admin-overlay"
            role="dialog"
            aria-modal="true"
            onMouseDown={(event) => { if (event.target === event.currentTarget) setShowAndroid(false); }}
          >
            <div className="admin-panel">
              <AndroidRunnerPage onClose={() => setShowAndroid(false)} />
            </div>
          </div>
        )}
        {showPlayground && (auth?.user?.role === "admin" || auth?.user?.permissions?.includes("infrastructure")) && (
          <div
            className="admin-overlay"
            role="dialog"
            aria-modal="true"
            onMouseDown={(event) => { if (event.target === event.currentTarget) setShowPlayground(false); }}
          >
            <div className="admin-panel playground-overlay">
              <PlaygroundPage
                onClose={() => setShowPlayground(false)}
                sessions={playgroundSessions}
                openIds={playgroundOpenIds}
                onToggleOpen={togglePlaygroundOpen}
                onRefresh={loadPlaygroundSessions}
                maxDevices={playgroundMaxDevices}
                loading={playgroundLoading}
              />
            </div>
          </div>
        )}
        {showHelp && (
          <Suspense fallback={<div className="panel">Loading help…</div>}>
            <HelpPageLazy onClose={() => setShowHelp(false)} />
          </Suspense>
        )}
        </ErrorBoundary>
      </main>

      <AppFooter />

      {playgroundSessions.filter((session) => playgroundOpenIds.has(session.id)).map((session, index) => (
        <PlaygroundDeviceCard
          key={session.id}
          session={session}
          onChanged={loadPlaygroundSessions}
          floating
          index={index}
          onClose={() => togglePlaygroundOpen(session.id)}
        />
      ))}

      {auth?.authenticated && openDeviceReviewIds.map((reviewId, index) => {
        const deviceReview = deviceReviews[reviewId];
        if (!deviceReview) {
          return (
            <DeviceWorkspace
              key={`loading-${reviewId}`}
              title={`Android emulator — ${String(reviewId).slice(0, 8)}`}
              status="Loading…"
              onClose={() => closeOpenDevice(reviewId)}
              index={index}
              storageKey={`review:${reviewId}:loading`}
              reviewId={reviewId}
            >
              <div className="device-screen-placeholder">Loading device…</div>
            </DeviceWorkspace>
          );
        }
        return (
          <DeviceView
            key={reviewId}
            review={deviceReview}
            windowOnly
            forceOpen
            windowIndex={index}
            onCloseWindow={() => closeOpenDevice(reviewId)}
          />
        );
      })}

    </div>
  );
}

const DASHBOARD_STAGES = [
  "queued",
  "extracting",
  "collecting",
  "auditing",
  "syntax",
  "llm",
  "validating",
  "enriching",
  "report",
  "completed",
];


const DASHBOARD_STAGE_LABELS = {
  queued: "Queued",
  extracting: "Extracting",
  collecting: "Collecting",
  auditing: "Auditing",
  syntax: "Syntax checks",
  llm: "AI review",
  enriching: "Enriching findings",
  validating: "Validating",
  report: "Rendering report",
  completed: "Complete",
};


const PROJECT_STATUS_TONES = {
  completed: "success",
  failed: "danger",
  running: "info",
  queued: "warn",
  paused: "warn",
  cancelled: "neutral",
  draft: "neutral",
};


function dashboardStageLabel(stage) {
  const value = String(stage || "").toLowerCase();
  return DASHBOARD_STAGE_LABELS[value] || String(stage || "Working");
}

function dashboardStageProgress(stage) {
  const value = String(stage || "").toLowerCase();
  const index = DASHBOARD_STAGES.indexOf(value);
  if (index < 0) return 0;
  return Math.round(((index + 1) / DASHBOARD_STAGES.length) * 100);
}

function DashboardPanel({ onNewReview, onOpen, onOpenProjects }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [deleting, setDeleting] = useState("");
  // Keep optimistic deletions visible even if a dashboard poll started before
  // the server finished removing the project.
  const deletedProjects = useRef(new Set());
  const applyDashboard = (next) => {
    if (!next) return next;
    const projects = Array.isArray(next.projects)
      ? next.projects.filter((project) => !deletedProjects.current.has(project.id))
      : [];
    return { ...next, projects };
  };

  useEffect(() => {
    let active = true;
    const load = () => {
      getDashboard()
        .then((next) => {
          if (!active) return;
          setData(applyDashboard(next));
          setError("");
        })
        .catch((loadError) => {
          if (active) setError(loadError.message || "Could not load the dashboard.");
        });
    };
    load();
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      load();
    }, 10000);
    const onVisibility = () => {
      if (!document.hidden) load();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      active = false;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

  if (error && !data) return <div className="alert error">{error}</div>;
  if (!data) return <div className="panel">Loading dashboard...</div>;

  const totals = data.totals || {};
  const usage = data.usage || {};
  const resources = data.resources || {};
  const worker = resources.worker || {};
  const androidRunner = resources.android_runner || {};
  const browserRunner = resources.browser_runner || {};
  const allocation = resources.allocation || {};
  const api = resources.api || {};
  const workerResources = worker.resources || {};
  const activeReviews = data.active || [];
  const projects = data.projects || [];
  const androidHostState = androidRunner.instance_state
    || (isLocalHost() ? "docker-local" : androidRunner.configured ? "unknown" : "not configured");
  const memoryTotal = Number(workerResources.total_mem_mb || api.total_mem_mb || 0);
  const memoryFree = Number(workerResources.free_mem_mb || api.free_mem_mb || 0);
  const memoryUsed = memoryTotal && memoryFree ? Math.max(0, memoryTotal - memoryFree) : null;

  async function removeProject(project) {
    if (!window.confirm(`Delete project "${project.name}" and all of its reviews, reports, and proof-of-concept packs? This cannot be undone.`)) return;
    const snapshot = data;
    deletedProjects.current.add(project.id);
    setDeleting(project.id);
    setError("");
    // Remove the row immediately. The server may delete files, containers, and
    // review records for several seconds; the operator should not wait for that
    // work before the project disappears from the dashboard.
    setData((current) => (current
      ? {
          ...current,
          projects: (current.projects || []).filter((item) => item.id !== project.id),
          totals: {
            ...(current.totals || {}),
            projects: Math.max(0, Number(current.totals?.projects || 0) - 1),
            reviews: Math.max(0, Number(current.totals?.reviews || 0) - Number(project.count || 0)),
          },
        }
      : current));
    try {
      await deleteProject(project.id);
      getDashboard().then((next) => setData(applyDashboard(next))).catch(() => {});
    } catch (deleteError) {
      deletedProjects.current.delete(project.id);
      setData((current) => (current
        ? {
            ...current,
            projects: [project, ...(current.projects || [])],
            totals: snapshot?.totals || current.totals,
          }
        : current));
      setError(deleteError.message || "Could not delete the project.");
    } finally {
      setDeleting("");
    }
  }

  return (
    <section className="dashboard-page">
      <div className="dashboard-head">
        <div>
          <div className="eyebrow">Dashboard</div>
          <h1>Review operations</h1>
          <p className="lede">Projects, active scans, findings, and worker capacity at a glance.</p>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}

      <div className="dashboard-kpis">
        <div className="dashboard-kpi">
          <span>Projects</span>
          <strong>{totals.projects || 0}</strong>
          <small>{totals.reviews || 0} review{(totals.reviews || 0) === 1 ? "" : "s"} · {Math.max(0, (totals.projects || 0) - projects.length)} without reviews</small>
        </div>
        <div className={`dashboard-kpi ${totals.active ? "warn" : ""}`}>
          <span>In progress</span>
          <strong>{totals.active || 0}</strong>
          <small>{totals.running || 0} running · {totals.queued || 0} queued · {totals.paused || 0} paused{totals.android_scan_active ? ` · ${totals.android_scan_active} Android scan` : ""}</small>
        </div>
        <div className="dashboard-kpi success">
          <span>Completed</span>
          <strong>{totals.completed || 0}</strong>
          <small>{totals.failed || 0} failed · {totals.cancelled || 0} cancelled</small>
        </div>
        <div className="dashboard-kpi danger">
          <span>Findings</span>
          <strong>{totals.findings || 0}</strong>
          <small>{totals.critical || 0} critical · {totals.high || 0} high · {totals.medium || 0} medium · {totals.low || 0} low</small>
        </div>
        <div className="dashboard-kpi">
          <span>Model usage</span>
          <strong>{formatTokens(usage.total_tokens)}</strong>
          <small>{usage.calls || 0} calls · {formatUsageCost(usage)}</small>
        </div>
      </div>

      {activeReviews.length ? (
        <div className="panel dashboard-live">
          <div className="panel-head">
            <div>
              <h3>Live scans</h3>
            </div>
            <div className="dashboard-live-actions">
              <Badge tone="warn">{activeReviews.length} active</Badge>
            </div>
          </div>
          <div className="dashboard-live-list">
            {activeReviews.map((review) => {
              const scan = review.android_scan;
              const scanRunning = scan?.status === "running";
              const modules = Array.isArray(scan?.modules) ? scan.modules : [];
              const done = modules.filter((module) => module.status && module.status !== "queued" && module.status !== "running").length;
              const progress = scanRunning
                ? (modules.length ? Math.round((done / modules.length) * 100) : 0)
                : dashboardStageProgress(review.stage);
              const indeterminate = scanRunning || ["llm", "enriching"].includes(String(review.stage || "").toLowerCase());
              const tone = scanRunning ? "info" : review.status === "running" ? "info" : review.status === "paused" ? "warn" : "neutral";
              const stageLabel = scanRunning ? "Android scan" : dashboardStageLabel(review.stage || review.status);
              const meta = scanRunning
                ? `MASTG · ${done}/${modules.length || "—"} modules`
                : `${formatTokens(review.usage?.total_tokens)} tokens`;
              const startedAt = scanRunning ? scan.started_at : (review.started_at || review.created_at);
              const findingCounts = review.finding_counts || {};
              const findingTotal = Number(findingCounts.total) || 0;
              const findingParts = ["critical", "high", "medium", "low"]
                .map((severity) => [severity, Number(findingCounts[severity]) || 0])
                .filter(([, count]) => count > 0)
                .map(([severity, count]) => `${count}${severity[0].toUpperCase()}`);
              return (
                <button type="button" className="dashboard-live-row" key={review.id} onClick={() => onOpen(review.id)}>
                  <div className="dashboard-live-main">
                    <strong>{review.app_name || review.project || review.filename || "Review"}</strong>
                    <small>{review.filename || review.project || "review"} · {formatBytes(review.size_bytes || 0)}{review.scan_speed_label ? ` · ${review.scan_speed_label}` : ""}</small>
                  </div>
                  <div className="dashboard-live-stage">
                    <div className="dashboard-live-stage-label">
                      <span>
                        {(review.status === "running" || scanRunning) && <i className="dashboard-pulse" aria-hidden="true" />}
                        {stageLabel}
                      </span>
                      <span>{indeterminate ? "working" : `${progress}%`}</span>
                    </div>
                    <div className={`dashboard-live-track${indeterminate ? " indeterminate" : ""}`}>
                      <span style={indeterminate ? undefined : { width: `${Math.max(3, progress)}%` }} />
                    </div>
                  </div>
                  <div className="dashboard-live-meta">
                    <Badge tone={tone}>{scanRunning ? "scan" : review.status}</Badge>
                    <small>{formatElapsed(startedAt)} · {meta}</small>
                    <small className={findingTotal ? "dashboard-live-findings" : "dashboard-live-findings empty"}>
                      {`${findingTotal} finding${findingTotal === 1 ? "" : "s"}${findingParts.length ? ` · ${findingParts.join(" ")}` : ""}`}
                    </small>
                  </div>
                  <span className="dashboard-live-open">Open →</span>
                </button>
              );
            })}
          </div>
        </div>
      ) : (
        <div className="dashboard-idle">
          <div className="dashboard-idle-copy">
            <Badge tone="success">Idle</Badge>
            <strong>No scans running or queued</strong>
            <span>The worker is online and ready for the next review.</span>
          </div>
        </div>
      )}

      <div className="panel dashboard-resources">
        <div className="panel-head">
          <div>
            <h3>Resources</h3>
          </div>
          <Badge tone={worker.online ? "success" : "danger"}>{worker.online ? "online" : "offline"}</Badge>
        </div>
        <div className="dashboard-resource-grid">
          <div><span>API</span><strong>online</strong><small>{api.rss_mb || 0} MB RSS</small></div>
          <div><span>Worker</span><strong>{worker.online ? (worker.status || "idle") : "offline"}</strong><small>{worker.active_count || 0} / {worker.concurrency || allocation.concurrency || 0} AI slots{worker.light_concurrency ? ` + ${worker.light_concurrency} light` : ""}</small></div>
          <div><span>PostgreSQL</span><strong>{resources.storage || "—"}</strong><small>control plane and review records</small></div>
          <div><span>Queue</span><strong>{resources.queue?.pending || 0}</strong><small>{resources.queue?.active || 0} active</small></div>
          <div><span>Android host</span><strong>{androidHostState}</strong><small>local Docker runner</small></div>
          <div><span>Android emulator</span><strong>{androidRunner.ready ? "ready" : androidRunner.booting ? "booting" : androidRunner.idle ? "idle" : androidRunner.configured ? "unavailable" : "not configured"}</strong><small>{androidRunner.api_level ? `API ${androidRunner.api_level} · emulator` : "emulator"}</small></div>
          <div><span>Browser runner</span><strong>{browserRunner.ready ? "ready" : browserRunner.idle ? "idle" : browserRunner.configured ? "unavailable" : "not configured"}</strong><small>Chromium on demand</small></div>
          <div><span>Scan allocation</span><strong>{allocation.scan_memory_mb || 0} MB</strong><small>{allocation.scan_cpus || 0} CPU · {allocation.scan_pids || 0} PIDs</small></div>
          <div><span>Worker memory</span><strong>{workerResources.rss_mb ? `${workerResources.rss_mb} MB` : "—"}</strong><small>{workerResources.loadavg?.join(" / ") || "load unavailable"}</small></div>
          <div><span>System memory</span><strong>{memoryUsed != null ? `${memoryUsed} MB used` : "—"}</strong><small>{memoryTotal ? `${memoryTotal} MB total` : "—"}</small></div>
          <div><span>Uptime</span><strong>{formatUptime(api.uptime_seconds)}</strong><small>API process</small></div>
          <div><span>Worker heartbeat</span><strong>{worker.age_ms != null ? (worker.age_ms < 1000 ? "now" : `${Math.round(worker.age_ms / 1000)}s ago`) : "—"}</strong><small>{worker.last_seen ? new Date(worker.last_seen).toLocaleTimeString() : "no heartbeat"}</small></div>
        </div>
      </div>

      <div className="panel dashboard-projects">
        <div className="panel-head">
          <div>
            <h3>Recent projects</h3>
          </div>
        </div>
        {projects.length ? (
          <div className="table-wrap">
            <table className="dashboard-table">
              <thead>
                <tr><th>Project</th><th>Reviews</th><th>Latest</th><th>Findings</th><th>Usage</th><th /></tr>
              </thead>
              <tbody>
                {projects.map((project) => {
                  const latest = project.latest;
                  const latestScan = latest?.android_scan;
                  const latestWebScan = latest?.web_scan;
                  const scanRunning = latestScan?.status === "running" || latestWebScan?.status === "running";
                  const scanQueued = !scanRunning && (latestScan?.status === "queued" || latestWebScan?.status === "queued");
                  const findingCounts = latest?.finding_counts || {};
                  const findingTotal = Number(findingCounts.total) || 0;
                  return (
                    <tr key={project.id}>
                      <td><strong>{project.name}</strong><br /><span className="note">{project.owner_name || "—"}</span></td>
                      <td>{project.count || 0}</td>
                      <td><Badge tone={scanRunning || scanQueued ? "info" : latest.status === "completed" ? "success" : latest.status === "failed" ? "danger" : latest.status === "running" ? "info" : "neutral"}>{scanRunning ? "scan running" : scanQueued ? "scan queued" : latest.status}</Badge><br /><span className="note">{scanRunning || scanQueued ? new Date(latestScan?.started_at || latestWebScan?.started_at || latest.created_at).toLocaleDateString() : latest.completed_at ? new Date(latest.completed_at).toLocaleDateString() : new Date(latest.created_at).toLocaleDateString()}</span></td>
                      <td>{findingTotal ? `${findingCounts.critical || 0}C · ${findingCounts.high || 0}H · ${findingCounts.medium || 0}M · ${findingCounts.low || 0}L` : "—"}</td>
                      <td>{formatTokens(project.usage?.total_tokens)}<br /><span className="note">{project.usage?.calls || 0} calls · {formatUsageCost(project.usage)}</span></td>
                      <td>
                        <div className="dashboard-project-actions">
                          <button type="button" className="ghost" onClick={() => onOpen(latest.id)}>Open</button>
                          <button
                            type="button"
                            className="ghost danger"
                            disabled={deleting === project.id}
                            onClick={() => removeProject(project)}
                          >
                            {deleting === project.id ? "Deleting…" : "Delete"}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="note">No projects yet. Create your first review to populate the dashboard.</p>
        )}
      </div>

    </section>
  );
}

function ContextPanel({ review, onChange }) {
  const [editing, setEditing] = useState(false);
  const [note, setNote] = useState(review.context_note || "");
  const [busy, setBusy] = useState(false);
  const [rules, setRules] = useState(null);
  const [rulesError, setRulesError] = useState("");
  const [rulesBusy, setRulesBusy] = useState(false);

  useEffect(() => {
    setNote(review.context_note || "");
    setEditing(false);
  }, [review.id, review.context_note]);

  const scanRulesKey = [
    review.id,
    review.report_updated_at || "",
    review.status || "",
    review.ai_provider || "",
    review.ai_model || "",
    review.review_provider || "",
    review.review_model || "",
    review.review_mode || "",
    review.review_mode_requested || "",
    review.ai_secret_access ?? "",
    review.ai_credentials_and_secrets ?? "",
    review.project_ai_provider || "",
    review.project_ai_model || "",
    review.project_allow_ai_credentials_and_secrets ?? "",
  ].join("|");

  useEffect(() => {
    let active = true;
    if (!review.id) return undefined;
    setRulesBusy(true);
    getScanRules(review.id)
      .then((catalog) => {
        if (!active) return;
        setRules(catalog);
        setRulesError("");
      })
      .catch((error) => {
        if (active) setRulesError(error.message || "Could not load scan rules.");
      })
      .finally(() => {
        if (active) setRulesBusy(false);
      });
    return () => { active = false; };
  }, [scanRulesKey]);

  const editable = true;

  async function save() {
    setBusy(true);
    await onChange(review.id, note);
    setBusy(false);
    setEditing(false);
  }

  return (
    <>
      <div className="panel context-panel">
        <div className="preview-head">
          <h3>Scan context</h3>
          {editable && !editing && (
            <button type="button" className="ghost" onClick={() => setEditing(true)}>Edit</button>
          )}
        </div>
        {editing ? (
          <>
            <textarea
              className="context-input"
              value={note}
              maxLength={4000}
              placeholder="Example: The keys in .env are fake test fixtures. Test-only credentials in test/ are intentional."
              onChange={(event) => setNote(event.target.value)}
            />
            <div className="context-actions">
              <span className="note">{note.length}/4000</span>
              <button type="button" className="secondary" onClick={() => { setEditing(false); setNote(review.context_note || ""); }}>Cancel</button>
              <button type="button" className="primary" disabled={busy} onClick={save}>{busy ? "Saving..." : "Save context"}</button>
            </div>
          </>
        ) : (
          <p className="context-text">
            {review.context_note || "No dedicated scan context. Engagement notes are also passed to the reviewer."}
          </p>
        )}
      </div>
      <ScanRulesView catalog={rules} busy={rulesBusy} error={rulesError} review={review} />
    </>
  );
}

function SeverityBar({ counts }) {
  const segments = ["critical", "high", "medium", "low"]
    .map((severity) => [severity, Number(counts?.[severity]) || 0])
    .filter(([, value]) => value > 0);
  const total = segments.reduce((sum, [, value]) => sum + value, 0);
  if (!total) {
    return <div className="projects-no-findings">No findings in the latest scan</div>;
  }
  const label = segments.map(([severity, value]) => `${value} ${severity}`).join(", ");
  return (
    <>
      <div className="severity-bar" role="img" aria-label={label}>
        {segments.map(([severity, value]) => (
          <span key={severity} className={severity} style={{ flexGrow: value, minWidth: "3px" }} />
        ))}
      </div>
      <div className="projects-severity-legend">
        {segments.map(([severity, value]) => (
          <span key={severity} className={severity}><b>{value}</b> {severity}</span>
        ))}
        <span className="total">{total} total</span>
      </div>
    </>
  );
}

function projectTimestamp(review) {
  if (!review) return 0;
  const value = review.completed_at || review.report_updated_at || review.created_at;
  const time = value ? new Date(value).getTime() : 0;
  return Number.isFinite(time) ? time : 0;
}

function projectTimeAgo(isoOrTimestamp) {
  const time = typeof isoOrTimestamp === "number" ? isoOrTimestamp : new Date(isoOrTimestamp || 0).getTime();
  if (!Number.isFinite(time) || time <= 0) return "—";
  const minutes = Math.floor((Date.now() - time) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `${days}d ago`;
  return new Date(time).toLocaleDateString();
}

function projectInitials(name) {
  const parts = String(name || "?")
    .replace(/[^a-zA-Z0-9]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (!parts.length) return "?";
  return `${parts[0][0]}${parts[1]?.[0] || parts[0][1] || ""}`.toUpperCase().slice(0, 2);
}

function projectSourceLabel(review) {
  if (!review) return "—";
  if (review.repo_url) {
    try { return new URL(review.repo_url).hostname.replace(/^www\./, ""); } catch { return review.repo_provider || "Repository"; }
  }
  const name = String(review.filename || "");
  if (/\.(apk|xapk|apks|aab|apkm)$/i.test(name)) return "Android package";
  if (/folder upload/i.test(name)) return "Folder upload";
  if (/\.zip$/i.test(name)) return "ZIP archive";
  return "Upload";
}

function projectSeveritySummary(counts) {
  const data = counts || {};
  return ["critical", "high", "medium", "low"]
    .map((severity) => `${Number(data[severity]) || 0}${severity[0].toUpperCase()}`)
    .join(" ");
}

function buildProjectMeta(project) {
  const reviews = [...(project.reviews || [])].sort((a, b) => projectTimestamp(b) - projectTimestamp(a));
  const latest = project.latest || reviews[0] || null;
  const ordered = reviews;
  const active = ordered.find((review) => ["running", "queued", "paused"].includes(review.status)) || null;
  const target = active || ordered[0] || latest;
  const counts = latest?.counts || {};
  return {
    ...project,
    reviews: ordered,
    latest,
    active,
    target,
    status: target?.status || latest?.status || "draft",
    lastActivityAt: projectTimestamp(ordered[0]),
    counts,
    totalFindings: ["critical", "high", "medium", "low"].reduce((total, severity) => total + (Number(counts[severity]) || 0), 0),
    criticalHigh: (Number(counts.critical) || 0) + (Number(counts.high) || 0),
    usageSummary: usageTotals(project.usage),
    reviewCount: Number(project.count) || ordered.length,
  };
}

function ProjectActionsMenu({ project, user, onShare, onDeleteProject }) {
  const [shareOpen, setShareOpen] = useState(false);
  const [shareEmail, setShareEmail] = useState("");
  const [shareBusy, setShareBusy] = useState(false);
  const [shareError, setShareError] = useState("");
  const memberIds = (project.members || []).map((member) => (typeof member === "string" ? member : member?.id)).filter(Boolean);
  const canManage = user?.role === "admin" || project.owner_id === user?.id || memberIds.includes(user?.id);
  if (!canManage) return null;

  async function submitShare(event) {
    event.preventDefault();
    const email = shareEmail.trim();
    if (!email) {
      setShareError("Enter an email.");
      return;
    }
    setShareBusy(true);
    setShareError("");
    try {
      await onShare(project.id, email);
      setShareOpen(false);
      setShareEmail("");
    } catch (err) {
      setShareError(err?.message || "Could not share project.");
    } finally {
      setShareBusy(false);
    }
  }

  return (
    <>
      <details className="projects-menu">
        <summary aria-label={`Actions for ${project.name}`}>⋯</summary>
        <div className="projects-menu-list">
          <button
            type="button"
            onClick={(event) => {
              event.currentTarget.closest("details")?.removeAttribute("open");
              setShareError("");
              setShareEmail("");
              setShareOpen(true);
            }}
          >
            Share project
          </button>
          <button
            type="button"
            className="danger"
            onClick={(event) => {
              event.currentTarget.closest("details")?.removeAttribute("open");
              if (window.confirm(`Delete project "${project.name}" and all of its reports?`)) {
                onDeleteProject(project.id);
              }
            }}
          >
            Delete project
          </button>
        </div>
      </details>
      {shareOpen && (
        <div className="modal-backdrop" role="presentation" onClick={() => !shareBusy && setShareOpen(false)}>
          <form
            className="panel share-project-dialog"
            role="dialog"
            aria-modal="true"
            aria-label={`Share ${project.name}`}
            onClick={(event) => event.stopPropagation()}
            onSubmit={submitShare}
          >
            <h3>Share project</h3>
            <p className="note">Invite a workspace member by email.</p>
            <label className="settings-field">
              <span>Email</span>
              <input
                type="email"
                value={shareEmail}
                autoFocus
                disabled={shareBusy}
                onChange={(event) => setShareEmail(event.target.value)}
                placeholder="user@example.com"
              />
            </label>
            {shareError && <div className="alert error">{shareError}</div>}
            <div className="review-actions">
              <button type="button" className="ghost" disabled={shareBusy} onClick={() => setShareOpen(false)}>Cancel</button>
              <button type="submit" className="primary" disabled={shareBusy}>{shareBusy ? "Sharing…" : "Share"}</button>
            </div>
          </form>
        </div>
      )}
    </>
  );
}

function ProjectCard({ project, user, onOpen, onNewReview, onShare, onDeleteProject }) {
  const latest = project.latest || {};
  const target = project.target || latest;
  return (
    <article className="projects-card">
      <div className="projects-card-top">
        <div className="projects-identity">
          <span className="projects-avatar" aria-hidden="true">{projectInitials(project.name)}</span>
          <div>
            <h3 title={project.name}>{project.name}</h3>
            <p>{project.owner_name || "Unknown owner"} · {project.reviewCount} review{project.reviewCount === 1 ? "" : "s"}</p>
          </div>
        </div>
        <div className="projects-card-status">
          <Badge tone={PROJECT_STATUS_TONES[project.status] || "neutral"}>{project.status}</Badge>
          <span title={project.lastActivityAt ? new Date(project.lastActivityAt).toLocaleString() : "No activity"}>{projectTimeAgo(project.lastActivityAt)}</span>
        </div>
      </div>

      <div className="projects-findings">
        {project.totalFindings ? (
          <SeverityBar counts={project.counts} />
        ) : project.active ? (
          <div className="projects-pending"><span className="projects-pulse" aria-hidden="true" />Scan in progress — findings appear when the run completes</div>
        ) : project.status === "failed" ? (
          <div className="projects-pending danger">Latest scan failed — open the run for details</div>
        ) : (
          <div className="projects-no-findings">No findings in the latest scan</div>
        )}
      </div>

      <dl className="projects-facts">
        <div><dt>Stack</dt><dd title={latest.stack || ""}>{latest.stack || "Not detected"}</dd></div>
        <div><dt>Source</dt><dd>{projectSourceLabel(latest)}</dd></div>
        <div><dt>Speed</dt><dd>{project.scan_speed_label || "Fast"}</dd></div>
        <div><dt>Usage</dt><dd>{formatTokens(project.usageSummary.tokens)} · {formatUsageCost(project.usage)}</dd></div>
      </dl>

      <div className="projects-card-foot">
        {target?.id ? (
          <button type="button" className="primary" onClick={() => onOpen(target.id)}>
            {target.status === "completed" ? "Open report" : "View run"}
          </button>
        ) : (
          <button type="button" className="primary" onClick={() => onNewReview?.(project)}>New review</button>
        )}
        {latest.status === "completed" && (
          <a className="secondary" href={reportUrl(latest.id)} target="_blank" rel="noreferrer">Report ↗</a>
        )}
        <span className="projects-card-spacer" />
        <ProjectActionsMenu project={project} user={user} onShare={onShare} onDeleteProject={onDeleteProject} />
      </div>

      {project.reviews.length > 1 && (
        <details className="projects-history">
          <summary>{project.reviews.length - 1} earlier review{project.reviews.length - 1 === 1 ? "" : "s"}</summary>
          <ul>
            {project.reviews.slice(1).map((review) => (
              <li key={review.id}>
                <button type="button" onClick={() => onOpen(review.id)}>
                  <span>{new Date(review.completed_at || review.created_at).toLocaleDateString()}</span>
                  <span className={`mini-severity ${review.status === "completed" ? "low" : "medium"}`}>{review.status}</span>
                  <span className="projects-history-counts">{projectSeveritySummary(review.counts)}</span>
                </button>
              </li>
            ))}
          </ul>
        </details>
      )}
    </article>
  );
}

function ProjectsPage({ projects, onOpen, onNewReview, user, onShare, onDeleteProject }) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [sort, setSort] = useState("recent");
  const [view, setView] = useState(() => {
    const requested = new URLSearchParams(window.location.search).get("view");
    if (requested === "list" || requested === "grid") return requested;
    try { return localStorage.getItem("helioscan.projects.view") === "list" ? "list" : "grid"; } catch { return "grid"; }
  });

  useEffect(() => {
    try { localStorage.setItem("helioscan.projects.view", view); } catch { /* storage is optional */ }
  }, [view]);

  const items = projects.map(buildProjectMeta);
  const filterCounts = {
    all: items.length,
    active: items.filter((project) => ["running", "queued", "paused"].includes(project.status)).length,
    completed: items.filter((project) => project.status === "completed").length,
    failed: items.filter((project) => project.status === "failed").length,
  };
  const stats = {
    reviews: items.reduce((total, project) => total + project.reviewCount, 0),
    critical: items.reduce((total, project) => total + (Number(project.counts.critical) || 0), 0),
    high: items.reduce((total, project) => total + (Number(project.counts.high) || 0), 0),
    tokens: items.reduce((total, project) => total + project.usageSummary.tokens, 0),
    cost: items.reduce((total, project) => total + project.usageSummary.cost, 0),
    costEstimated: items.some((project) => project.usageSummary.estimated),
    unpriced: items.some((project) => project.usageSummary.unpriced),
  };
  const normalizedQuery = query.trim().toLowerCase();
  const visible = items
    .filter((project) => {
      if (statusFilter === "active") return ["running", "queued", "paused"].includes(project.status);
      if (statusFilter === "all") return true;
      return project.status === statusFilter;
    })
    .filter((project) => {
      if (!normalizedQuery) return true;
      return [
        project.name,
        project.owner_name,
        project.latest?.stack,
        project.latest?.client,
        project.latest?.repo_url,
        project.latest?.filename,
      ].filter(Boolean).join(" ").toLowerCase().includes(normalizedQuery);
    })
    .sort((a, b) => {
      if (sort === "name") return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
      if (sort === "findings") return b.totalFindings - a.totalFindings;
      if (sort === "severity") return b.criticalHigh - a.criticalHigh;
      if (sort === "reviews") return b.reviewCount - a.reviewCount;
      return b.lastActivityAt - a.lastActivityAt;
    });

  const filters = [
    ["all", "All"],
    ["active", "Active"],
    ["completed", "Completed"],
    ["failed", "Failed"],
  ];

  return (
    <section className="projects-page">
      <div className="projects-head">
        <div>
          <div className="eyebrow">Projects</div>
          <h1>All projects</h1>
          <p className="lede">Every engagement, its latest scan, and the findings that need attention.</p>
        </div>
      </div>

      <div className="projects-stats">
        <div><span>Projects</span><strong>{items.length}</strong></div>
        <div><span>Reviews</span><strong>{stats.reviews}</strong></div>
        <div className={filterCounts.active ? "warn" : ""}><span>Active</span><strong>{filterCounts.active}</strong></div>
        <div className={stats.critical ? "danger" : ""}><span>Critical</span><strong>{stats.critical}</strong><small>{stats.high} high</small></div>
        <div><span>Model usage</span><strong>{formatTokens(stats.tokens)}</strong><small>{stats.unpriced ? (stats.cost > 0 ? `${stats.costEstimated ? "~" : ""}${formatCost(stats.cost)} + unpriced` : "Unpriced") : `${stats.costEstimated && stats.cost > 0 ? "~" : ""}${formatCost(stats.cost)}`}</small></div>
      </div>

      <div className="projects-toolbar">
        <div className="projects-search">
          <input
            type="search"
            aria-label="Search projects"
            placeholder="Search projects, owners, stacks, or repositories"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </div>
        <div className="projects-filters" role="group" aria-label="Filter projects by status">
          {filters.map(([value, label]) => (
            <button
              key={value}
              type="button"
              className={statusFilter === value ? "active" : ""}
              aria-pressed={statusFilter === value}
              onClick={() => setStatusFilter(value)}
            >
              {label} <b>{filterCounts[value]}</b>
            </button>
          ))}
        </div>
        <label className="projects-sort">
          <span>Sort</span>
          <select value={sort} onChange={(event) => setSort(event.target.value)}>
            <option value="recent">Recent activity</option>
            <option value="name">Name A–Z</option>
            <option value="severity">Most critical/high</option>
            <option value="findings">Most findings</option>
            <option value="reviews">Most reviews</option>
          </select>
        </label>
        <div className="projects-view" role="group" aria-label="Project layout">
          <button type="button" className={view === "grid" ? "active" : ""} aria-pressed={view === "grid"} onClick={() => setView("grid")}>Grid</button>
          <button type="button" className={view === "list" ? "active" : ""} aria-pressed={view === "list"} onClick={() => setView("list")}>List</button>
        </div>
      </div>

      {visible.length === 0 ? (
        <div className="history-empty">
          No projects match {normalizedQuery ? `“${query.trim()}”` : "this filter"}.
        </div>
      ) : view === "grid" ? (
        <div className="projects-grid">
          {visible.map((project) => (
            <ProjectCard
              key={project.id}
              project={project}
              user={user}
              onOpen={onOpen}
              onNewReview={onNewReview}
              onShare={onShare}
              onDeleteProject={onDeleteProject}
            />
          ))}
        </div>
      ) : (
        <div className="projects-table-wrap">
          <table className="projects-table">
            <thead>
              <tr>
                <th>Project</th>
                <th>Status</th>
                <th className="projects-col-reviews">Reviews</th>
                <th className="projects-col-findings">Findings</th>
                <th className="projects-col-usage">Usage</th>
                <th className="projects-col-activity">Last activity</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {visible.map((project) => (
                <tr key={project.id}>
                  <td>
                    <div className="projects-cell-project">
                      <span className="projects-avatar small" aria-hidden="true">{projectInitials(project.name)}</span>
                      <div>
                        <strong>{project.name}</strong>
                        <small>{project.owner_name || "Unknown owner"} · {project.latest?.stack || "Stack not detected"}{project.scan_speed_label ? ` · ${project.scan_speed_label}` : ""}</small>
                        <small className="projects-cell-mobile-findings">
                          {project.totalFindings
                            ? projectSeveritySummary(project.counts)
                            : project.active ? "In progress" : project.status === "failed" ? "Failed" : "No findings"}
                        </small>
                      </div>
                    </div>
                  </td>
                  <td><Badge tone={PROJECT_STATUS_TONES[project.status] || "neutral"}>{project.status}</Badge></td>
                  <td className="projects-col-reviews">{project.reviewCount}</td>
                  <td className="projects-col-findings">
                    {project.totalFindings ? (
                      <span className="projects-inline-sev">
                        {["critical", "high", "medium", "low"].filter((severity) => Number(project.counts[severity]) > 0).map((severity) => (
                          <span key={severity} className={severity}>{Number(project.counts[severity])}{severity[0].toUpperCase()}</span>
                        ))}
                      </span>
                    ) : project.active ? (
                      <span className="projects-inline-pending">In progress</span>
                    ) : project.status === "failed" ? (
                      <span className="projects-inline-pending danger">Failed</span>
                    ) : <span className="note">None</span>}
                  </td>
                  <td className="projects-col-usage">{formatTokens(project.usageSummary.tokens)}<br /><small className="note">{formatUsageCost(project.usage)}</small></td>
                  <td className="projects-col-activity" title={project.lastActivityAt ? new Date(project.lastActivityAt).toLocaleString() : "No activity"}>{projectTimeAgo(project.lastActivityAt)}</td>
                  <td>
                    <div className="projects-row-actions">
                      {project.target?.id ? (
                        <button type="button" className="secondary" onClick={() => onOpen(project.target.id)}>Open</button>
                      ) : (
                        <button type="button" className="secondary" onClick={onNewReview}>New review</button>
                      )}
                      <ProjectActionsMenu project={project} user={user} onShare={onShare} onDeleteProject={onDeleteProject} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function ScanRulesView({ catalog, busy, error, review }) {
  const [showAll, setShowAll] = useState(false);
  const [copied, setCopied] = useState(false);

  if (busy && !catalog) {
    return (
      <div className="panel scan-rules-panel">
        <div className="preview-head"><h3>Scan rules</h3><span>Loading…</span></div>
      </div>
    );
  }
  if (error) {
    return (
      <div className="panel scan-rules-panel">
        <div className="preview-head"><h3>Scan rules</h3></div>
        <p className="note">{error}</p>
      </div>
    );
  }
  if (!catalog) return null;

  const config = catalog.review || {};
  const iosReview = Boolean(config.ios) || Boolean(review?.partial?.ios) || /\.ipa$/i.test(String(review?.filename || ""));
  const deterministic = catalog.deterministic || { groups: [], summary: {} };
  const ai = catalog.ai || { groups: [], summary: {} };
  const dynamic = catalog.dynamic || { groups: [] };
  const firewall = catalog.firewall || {};
  const modeLabels = {
    opencode: "OpenCode",
    deterministic: "Deterministic",
    agent: "Agent loop",
    llm: "Single-pass",
    ai: "AI review",
  };
  const providerLabels = {
    opencode: "OpenCode",
    ollama: "Ollama",
    openai: "OpenAI",
    xai: "xAI Grok",
  };
  const providerKey = String(config.provider || "").trim().toLowerCase();
  const modeLabel = modeLabels[config.mode] || config.mode || "Deterministic";
  const providerLabel = providerLabels[providerKey] || config.provider || "";
  const showProviderChip = Boolean(providerLabel) && providerLabel.toLowerCase() !== modeLabel.toLowerCase();
  const firewallClass = firewall.raw_credentials_to_ai ? "scan-rules-firewall is-raw" : "scan-rules-firewall";
  const summary = catalog.summary || {};
  const filterRules = (group) => ({
    ...group,
    rules: (group.rules || []).filter((rule) => showAll || rule.status === "active"),
  });
  const deterministicGroups = (deterministic.groups || []).map(filterRules).filter((group) => group.rules.length);
  const aiGroups = (ai.groups || []).map(filterRules).filter((group) => group.rules.length);
  const dynamicGroups = (dynamic.groups || []).map(filterRules).filter((group) => group.rules.length);

  const copyIds = async () => {
    const ids = [
      ...deterministic.groups.flatMap((group) => group.rules.filter((rule) => rule.status === "active").map((rule) => rule.id)),
      ...ai.groups.flatMap((group) => group.rules.filter((rule) => rule.status === "active").map((rule) => rule.id)),
    ];
    try {
      await navigator.clipboard?.writeText(ids.join("\n"));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  const groupList = (groups, emptyText) => (groups.length ? (
    <div className="scan-method-list">
      {groups.map((group) => {
        const active = group.rules.filter((rule) => rule.status === "active").length;
        const findings = group.rules.reduce((sum, rule) => sum + (rule.findings || 0), 0);
        return (
          <details key={group.id} className="scan-method-item">
            <summary>
              <span>{group.label}</span>
              <span className="scan-method-count">
                {active} check{active === 1 ? "" : "s"}
                {findings ? ` · ${findings} finding${findings === 1 ? "" : "s"}` : ""}
              </span>
            </summary>
            {group.description && <p className="scan-method-desc">{group.description}</p>}
            <ul className="scan-method-rules">
              {group.rules.map((rule) => (
                <li key={rule.id}>
                  <span>{rule.title || rule.id}</span>
                  {rule.findings > 0 && <span className="scan-method-findings">{rule.findings}</span>}
                </li>
              ))}
            </ul>
          </details>
        );
      })}
    </div>
  ) : <p className="note">{emptyText}</p>);

  return (
    <div className="panel scan-rules-panel">
      <div className="preview-head">
        <h3>Scan rules</h3>
        <div className="scan-rules-head-actions">
          <button type="button" className="ghost compact" onClick={copyIds}>{copied ? "Copied" : "Copy rule IDs"}</button>
          <label className="scan-rules-toggle">
            <input type="checkbox" checked={showAll} onChange={(event) => setShowAll(event.target.checked)} />
            Show inactive
          </label>
        </div>
      </div>

      <div className="scan-rules-chips">
        <span className={`scan-rules-chip ${config.mode === "deterministic" ? "muted" : "blue"}`}>{modeLabel}</span>
        {showProviderChip ? <span className="scan-rules-chip">{providerLabel}</span> : null}
        {config.model ? <span className="scan-rules-chip">{config.model}</span> : null}
        <span className="scan-rules-chip">{config.speed_label || config.scan_speed || "—"}</span>
        <span className="scan-rules-chip">{iosReview ? "iOS package" : config.apk ? "Android package" : "Source"}</span>
        <span className={`scan-rules-chip ${config.enrich ? "blue" : "muted"}`}>Enrichment {config.enrich ? "on" : "off"}</span>
        {!iosReview && <span className={`scan-rules-chip ${config.dynamic ? "blue" : "muted"}`}>Dynamic {config.dynamic ? "on" : "off"}</span>}
      </div>

      <div className="scan-rules-summary">
        <span><strong>{summary.deterministic_rules || deterministic.summary?.total || 0}</strong> checks</span>
        <span><strong>{summary.active_rules || deterministic.summary?.active || 0}</strong> active</span>
        <span><strong>{summary.rules_with_findings || 0}</strong> produced findings</span>
        <span><strong>{summary.ai_rules || ai.summary?.active || 0}</strong> AI lanes</span>
      </div>

      <p className={firewallClass}>
        {firewall.raw_credentials_to_ai
          ? "Credential firewall: raw credential access enabled for this project · AI may receive raw secret values · Vault capture before AI · outputs redacted"
          : "Credential firewall: raw values withheld from AI · sanitized workspace · Vault capture before AI"}
        {firewall.shell_denied && firewall.external_directory_denied ? " · shell and external reads denied" : ""}
      </p>

      <h4 className="scan-rules-heading">Methodology</h4>
      {groupList(deterministicGroups, "No deterministic checks are active for this review.")}

      <h4 className="scan-rules-heading">AI guidance</h4>
      {groupList(aiGroups, ai.active ? "No AI guidance is active for this review." : "This review ran deterministically; no AI guidance was used.")}

      {!iosReview && dynamic.active ? (
        <>
          <h4 className="scan-rules-heading">Dynamic verification</h4>
          {groupList(dynamicGroups, "No dynamic probes are available for this review.")}
        </>
      ) : null}

      <p className="scan-rules-footnote">
        Catalog v{catalog.catalog_version} · {String(catalog.generated_at || "").replace("T", " ").slice(0, 19)} UTC. Rules are heuristics, not guarantees.
      </p>
    </div>
  );
}

function formatWallClock(ms) {
  const value = Number(ms) || 0;
  if (!value) return "—";
  if (value < 60000) return `${Math.round(value / 1000)}s`;
  const minutes = Math.round(value / 60000);
  return minutes < 60 ? `${minutes} min` : `${(minutes / 60).toFixed(1)} h`;
}
