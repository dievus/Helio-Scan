import path from "node:path";
import fs from "node:fs";
import dotenv from "dotenv";

dotenv.config({ path: path.resolve(process.cwd(), ".env") });

const number = (value, fallback) => {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
};
const count = (value, fallback) => {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
};
const limit = (value, fallback) => {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) return fallback;
  return parsed;
};

const publicBaseUrl = String(process.env.PUBLIC_BASE_URL || "https://127.0.0.1:8443").replace(/\/+$/, "");
const allowInsecureHttp = String(process.env.ALLOW_INSECURE_HTTP || "").toLowerCase() === "true";
if (!allowInsecureHttp && !publicBaseUrl.startsWith("https://")) {
  throw new Error("PUBLIC_BASE_URL must use https://. Set ALLOW_INSECURE_HTTP=true only for an explicitly insecure local development deployment.");
}
const venvPython = fs.existsSync("/opt/venv/bin/python3") ? "/opt/venv/bin/python3" : "python3";
const cookieSecure = !allowInsecureHttp
  || String(process.env.COOKIE_SECURE || "").toLowerCase() === "true"
  || publicBaseUrl.startsWith("https://");
const llmAllowedHosts = String(process.env.LLM_BASE_URL_ALLOWLIST || "")
  .split(",")
  .map((entry) => entry.trim().toLowerCase())
  .filter(Boolean);
const nodeEnv = String(process.env.NODE_ENV || "development").toLowerCase();
const trustProxy = (() => {
  const raw = String(process.env.TRUST_PROXY ?? "1").trim();
  if (/^(?:[0-9]|[1-9][0-9])$/.test(raw)) return Number(raw);
  if (raw === "false") return false;
  if (raw === "true") {
    if (nodeEnv === "production") {
      throw new Error("TRUST_PROXY=true is not allowed in production; set the number of trusted proxy hops (for example 1) or false.");
    }
    return true;
  }
  if (raw === "loopback" || raw === "linklocal" || raw === "uniquelocal") return raw;
  throw new Error("TRUST_PROXY must be false, a hop count (0-99), or a trusted proxy setting such as loopback.");
})();
export const config = {
  port: number(process.env.PORT, 3000),
  dataDir: path.resolve(process.env.DATA_DIR || path.join(process.cwd(), "data")),
  workspacesDir: path.resolve(process.env.WORKSPACES_DIR || path.join(process.cwd(), "workspaces")),
  databaseUrl: String(process.env.DATABASE_URL || "").trim(),
  databaseSsl: String(process.env.DATABASE_SSL || "false").toLowerCase() === "true",
  databaseSslRejectUnauthorized: String(process.env.DATABASE_SSL_REJECT_UNAUTHORIZED || "true").toLowerCase() !== "false",
  reviewKitDir: path.resolve(process.env.REVIEW_KIT_DIR || path.join(process.cwd(), "review-kit")),
  // Explicit host:port entries that may be imported over HTTP. Keep this
  // empty unless the deployment needs an internal Gitea/Gogs host.
  repoImportAllowedHosts: String(process.env.REPO_IMPORT_ALLOWED_HOSTS || "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean),
  maxUploadBytes: limit(process.env.MAX_UPLOAD_BYTES, 4 * 1024 * 1024 * 1024),
  maxFileBytes: limit(process.env.MAX_FILE_BYTES, 2 * 1024 * 1024 * 1024),
  maxFiles: limit(process.env.MAX_FILES, 100000),
  maxUncompressedBytes: limit(process.env.MAX_UNCOMPRESSED_BYTES, 16 * 1024 * 1024 * 1024),
  maxCompressionRatio: number(process.env.MAX_COMPRESSION_RATIO, 120),
  reviewConcurrency: number(process.env.REVIEW_CONCURRENCY, 1),
  reviewLightConcurrency: number(process.env.REVIEW_LIGHT_CONCURRENCY, 1),
  reviewTimeoutMs: number(process.env.REVIEW_TIMEOUT_MS, 15 * 60 * 1000),
  reviewLogLimit: number(process.env.REVIEW_LOG_LIMIT, 2000),
  reviewActivityLimit: number(process.env.REVIEW_ACTIVITY_LIMIT, 2000),
  malwareScan: String(process.env.MALWARE_SCAN || "true").toLowerCase() !== "false",
  malwareQuarantine: String(process.env.MALWARE_QUARANTINE || "false").toLowerCase() === "true",
  malwareTimeoutMs: number(process.env.MALWARE_TIMEOUT_MS, 120000),
  virustotalEnabled: String(process.env.VIRUSTOTAL_ENABLED || "true").toLowerCase() !== "false",
  virustotalUpload: String(process.env.VIRUSTOTAL_UPLOAD || "false").toLowerCase() === "true",
  virustotalApiKey: String(process.env.VIRUSTOTAL_API_KEY || "").trim(),
  workerShutdownGraceMs: number(process.env.WORKER_SHUTDOWN_GRACE_MS, 15000),
  reviewRunner: String(process.env.REVIEW_RUNNER || "process").toLowerCase(),
  dockerSocket: String(process.env.DOCKER_SOCKET || "/var/run/docker.sock"),
  scanImage: String(process.env.SCAN_IMAGE || "helio-scan-server:local"),
  scanMemoryBytes: number(process.env.SCAN_MEMORY_BYTES, 2 * 1024 * 1024 * 1024),
  scanCpus: number(process.env.SCAN_CPUS, 2),
  apkScanMemoryBytes: number(process.env.APK_SCAN_MEMORY_BYTES, 4 * 1024 * 1024 * 1024),
  apkScanCpus: number(process.env.APK_SCAN_CPUS, 2),
  scanPids: number(process.env.SCAN_PIDS, 512),
  scanNetwork: String(process.env.SCAN_NETWORK || "").trim(),
  playgroundImage: String(process.env.PLAYGROUND_IMAGE || process.env.ANDROID_RUNNER_IMAGE || "helio-scan-android-runner").trim(),
  playgroundNamePrefix: String(process.env.PLAYGROUND_NAME_PREFIX || "helio-scan-playground").replace(/[^A-Za-z0-9_.-]/g, "-") || "helio-scan-playground",
  playgroundMaxDevices: number(process.env.PLAYGROUND_MAX_DEVICES, 1),
  playgroundPerUserQuota: number(process.env.PLAYGROUND_PER_USER_QUOTA, 0),
  playgroundMemoryBytes: number(process.env.PLAYGROUND_MEMORY_BYTES, 2 * 1024 * 1024 * 1024),
  playgroundCpus: number(process.env.PLAYGROUND_CPUS, 1),
  playgroundIdleStopMs: number(process.env.PLAYGROUND_IDLE_STOP_MS, 5 * 60 * 1000),
  playgroundTtlMs: number(process.env.PLAYGROUND_TTL_MS, 30 * 60 * 1000),
  playgroundNetwork: String(process.env.PLAYGROUND_NETWORK || "").trim(),
  reportTtlMs: number(process.env.REPORT_TTL_HOURS, 168) * 60 * 60 * 1000,
  reviewMode: String(process.env.REVIEW_MODE || "deterministic").toLowerCase(),
  agentMaxSteps: number(process.env.AGENT_MAX_STEPS, 0),
  agentMaxTokens: number(process.env.AGENT_MAX_TOKENS, 1500000),
  agentFinalTimeoutMs: number(process.env.AGENT_FINAL_TIMEOUT_MS, 600000),
  agentToolOutputBytes: number(process.env.AGENT_TOOL_OUTPUT_BYTES, 12000),
  agentContextBytes: number(process.env.AGENT_CONTEXT_BYTES, 200000),
  agentMaxReadBytes: number(process.env.AGENT_MAX_READ_BYTES, 28000),
  agentMaxGrepResults: number(process.env.AGENT_MAX_GREP_RESULTS, 60),
  agentFollowUpEnabled: String(process.env.AGENT_FOLLOWUP || "true").toLowerCase() !== "false",
  agentFollowUpMaxAttempts: number(process.env.AGENT_FOLLOWUP_MAX_ATTEMPTS, 3),
  agentFollowUpTtlMs: number(process.env.AGENT_FOLLOWUP_TTL_MS, 45 * 60 * 1000),
  opengrepEnabled: String(process.env.OPENGREP_ENABLED || "true").toLowerCase() !== "false",
  opengrepConfig: String(process.env.OPENGREP_CONFIG || "auto").trim(),
  opengrepTimeoutMs: number(process.env.OPENGREP_TIMEOUT_MS, 900000),
  opengrepJobs: number(process.env.OPENGREP_JOBS, 2),
  opengrepMaxFindings: number(process.env.OPENGREP_MAX_FINDINGS, 200),
  llmProvider: String(process.env.LLM_PROVIDER || "none").toLowerCase(),
  ollamaAgentLoop: String(process.env.OLLAMA_AGENT_LOOP || "false").toLowerCase() === "true",
  ollamaNumCtx: number(process.env.OLLAMA_NUM_CTX, 0),
  // Leave enough room for local/reasoning models to emit JSON (and any
  // leftover thinking tokens) after a packed prompt. 4k was too tight for
  // Fast single-pass reviews that filled the prompt almost to the ctx ceiling.
  ollamaPromptReserveTokens: number(process.env.OLLAMA_PROMPT_RESERVE_TOKENS, 4096),
  ollamaTimeoutMs: number(process.env.OLLAMA_TIMEOUT_MS, 600000),
  opencodeBin: String(process.env.OPENCODE_BIN || "opencode"),
  opencodeModel: String(process.env.REVIEW_MODEL || process.env.OPENCODE_MODEL || "").trim(),
  opencodeAgent: String(process.env.REVIEW_AGENT || "plan").trim(),
  opencodeTimeoutMs: number(process.env.OPENCODE_TIMEOUT_MS, 20 * 60 * 1000),
  enrichRepair: String(process.env.ENRICH_REPAIR || "true").toLowerCase() !== "false",
  enrichRepairMax: number(process.env.ENRICH_REPAIR_MAX, 8),
  enrichTimeoutMs: number(process.env.ENRICH_TIMEOUT_MS, 10 * 60 * 1000),
  disposition: String(process.env.DISPOSITION || "true").toLowerCase() !== "false",
  dispositionTimeoutMs: number(process.env.DISPOSITION_TIMEOUT_MS, 5 * 60 * 1000),
  dynamicConcurrency: number(process.env.DYNAMIC_CONCURRENCY, 1),
  dynamicTimeoutMs: number(process.env.DYNAMIC_TIMEOUT_MS, 20 * 60 * 1000),
  dynamicMaxRequests: number(process.env.DYNAMIC_MAX_REQUESTS, 100),
  dynamicRateMs: number(process.env.DYNAMIC_RATE_MS, 500),
  dynamicRequestTimeoutMs: number(process.env.DYNAMIC_REQUEST_TIMEOUT_MS, 10000),
  dynamicMaxSteps: number(process.env.DYNAMIC_MAX_STEPS, 25),
  dynamicVerifyInsecureTls: String(process.env.DYNAMIC_VERIFY_INSECURE_TLS || "true").toLowerCase() !== "false",
  androidRunnerUrl: String(process.env.ANDROID_RUNNER_URL || "").replace(/\/+$/, ""),
  androidRunnerToken: String(process.env.ANDROID_RUNNER_TOKEN || "").trim(),
  androidRunnerTimeoutMs: number(process.env.ANDROID_RUNNER_TIMEOUT_MS, 10 * 60 * 1000),
  androidApiLevel: number(process.env.ANDROID_API_LEVEL, 34),
  androidApiLevel32: number(process.env.ANDROID_API_LEVEL_32, 30),
  androidPlaystoreApiLevel: number(process.env.ANDROID_PLAYSTORE_API_LEVEL, 34),
  androidDeviceMode: ["emulator", "playstore", "external"].includes(String(process.env.ANDROID_DEVICE_MODE || "").trim())
    ? String(process.env.ANDROID_DEVICE_MODE).trim()
    : "emulator",
  androidExternalSerial: String(process.env.ANDROID_EXTERNAL_SERIAL || "").trim(),
  androidExternalAdbAddress: String(process.env.ANDROID_EXTERNAL_ADB_ADDRESS || "").trim(),
  androidExternalAdbServer: String(process.env.ANDROID_EXTERNAL_ADB_SERVER || "").trim(),
  browserRunnerUrl: String(process.env.BROWSER_RUNNER_URL || "").replace(/\/+$/, ""),
  webRunnerUrl: String(process.env.WEB_RUNNER_URL || "http://web-runner:8080").replace(/\/+$/, ""),
  webRunnerToken: String(process.env.WEB_RUNNER_TOKEN || "").trim(),
  webScanTimeoutMs: number(process.env.WEB_SCAN_TIMEOUT_MS, 300000),
  webScanMaxRequests: number(process.env.WEB_SCAN_MAX_REQUESTS, 300),
  webScanAllowedHosts: String(process.env.WEB_SCAN_ALLOWED_HOSTS || "").trim(),
  webScanAllowClientHosts: String(process.env.WEB_SCAN_ALLOW_CLIENT_HOSTS || "true").toLowerCase() !== "false",
  webScanInsecureTls: String(process.env.WEB_SCAN_INSECURE_TLS || "false").toLowerCase() === "true",
  browserRunnerToken: String(process.env.BROWSER_RUNNER_TOKEN || "").trim(),
  browserRunnerTimeoutMs: number(process.env.BROWSER_RUNNER_TIMEOUT_MS, 5 * 60 * 1000),
  publicBaseUrl,
  allowInsecureHttp,
  cookieSecure,
  trustProxy,
  nodeEnv,
  llmAllowedHosts,
  ollamaUrl: String(process.env.OLLAMA_URL || "http://host.docker.internal:11434").replace(/\/+$/, ""),
  ollamaModel: String(process.env.OLLAMA_MODEL || "").trim(),
  openaiBaseUrl: String(process.env.OPENAI_BASE_URL || "https://api.openai.com/v1").replace(/\/+$/, ""),
  openaiApiKey: String(process.env.OPENAI_API_KEY || "").trim(),
  openaiModel: String(process.env.OPENAI_MODEL || "").trim(),
  xaiBaseUrl: String(process.env.XAI_BASE_URL || "https://api.x.ai/v1").replace(/\/+$/, ""),
  xaiApiKey: String(process.env.XAI_API_KEY || "").trim(),
  xaiModel: String(process.env.XAI_MODEL || "grok-4").trim(),
  llmMaxFiles: number(process.env.LLM_MAX_FILES, 45),
  llmMaxBytes: number(process.env.LLM_MAX_BYTES, 140000),
  llmTimeoutMs: number(process.env.LLM_TIMEOUT_MS, 180000),
  apkTimeoutMs: number(process.env.APK_TIMEOUT_MS, 900000),
  apkSastDecompile: String(process.env.APK_SAST_DECOMPILE || "true").toLowerCase() !== "false",
  dispositionToolBudget: number(process.env.DISPOSITION_TOOL_BUDGET, 16),
  androidCpus: number(process.env.ANDROID_CPUS, 2),
  androidMemLimit: String(process.env.ANDROID_MEM_LIMIT || "5g"),
  androidEmulatorCores: number(process.env.ANDROID_EMULATOR_CORES, 2),
  androidEmulatorMemoryMb: number(process.env.ANDROID_EMULATOR_MEMORY_MB, 2048),
  androidRunnerPoolSize: number(process.env.ANDROID_RUNNER_POOL_SIZE, 1),
  androidRunnerIdleContainerMs: number(process.env.ANDROID_RUNNER_IDLE_CONTAINER_MS, 15 * 60 * 1000),
  androidSnapshotName: String(process.env.ANDROID_SNAPSHOT_NAME || "default_boot").trim() || "default_boot",
  androidSnapshotExcludeApiLevels: String(process.env.ANDROID_SNAPSHOT_EXCLUDE_API_LEVELS || "24,26").trim(),
  androidRunnerNamePrefix: String(process.env.ANDROID_RUNNER_NAME_PREFIX || "helio-scan-android").replace(/[^A-Za-z0-9_.-]/g, "-") || "helio-scan-android",
  androidGoldenVolumePrefix: String(process.env.ANDROID_GOLDEN_VOLUME_PREFIX || "helio-scan-android-golden").replace(/[^A-Za-z0-9_.-]/g, "-"),
  androidGoldenApiLevels: String(process.env.ANDROID_GOLDEN_API_LEVELS || "34").split(",").map((item) => Number(item.trim())).filter((item) => Number.isInteger(item) && item > 0),
  androidGoldenPlaystore: String(process.env.ANDROID_GOLDEN_PLAYSTORE || "false").toLowerCase() === "true",
  androidGoldenPrewarm: String(process.env.ANDROID_GOLDEN_PREWARM || "false").toLowerCase() === "true",
  androidWarmPoolSize: count(process.env.ANDROID_WARM_POOL_SIZE, 0),
  vaultMasterKey: String(process.env.VAULT_MASTER_KEY || "").trim(),
  vaultAllowLegacyKey: String(process.env.VAULT_ALLOW_LEGACY_KEY || "false").toLowerCase() === "true",
  setupToken: String(process.env.SETUP_TOKEN || "").trim(),
  androidAllowUnrestrictedExec: String(process.env.ANDROID_ALLOW_UNRESTRICTED_EXEC || "false").toLowerCase() === "true",
  apkPythonBin: String(process.env.APK_PYTHON_BIN || venvPython),
  iosPythonBin: String(process.env.IOS_PYTHON_BIN || process.env.APK_PYTHON_BIN || venvPython),
  iosTimeoutMs: number(process.env.IOS_TIMEOUT_MS, 900000),
  iosMaxBinaryBytes: number(process.env.IOS_MAX_BINARY_BYTES, 256 * 1024 * 1024),
  bundletoolJar: String(process.env.BUNDLETOOL_JAR || "/usr/local/bin/bundletool.jar"),
  javaBin: String(process.env.JAVA_BIN || "java"),
  jadxBin: String(process.env.JADX_BIN || "jadx"),
  apktoolBin: String(process.env.APKTOOL_BIN || "apktool"),
  apkDecodeTimeoutMs: number(process.env.APK_DECODE_TIMEOUT_MS, 1800000),
  apkDecodeStallMs: number(process.env.APK_DECODE_STALL_MS, 180000),
  apkReviewDecodeTimeoutMs: number(process.env.APK_REVIEW_DECODE_TIMEOUT_MS, 300000),
  apkDecodeXmx: String(process.env.APK_DECODE_XMX || "2g").trim(),
  apkJadxThreads: number(process.env.APK_JADX_THREADS, 2),
};

export const paths = {
  uploads: path.join(config.dataDir, "uploads"),
  reviews: path.join(config.dataDir, "reviews"),
  db: path.join(config.dataDir, "reviews.json"),
};

for (const dir of [config.dataDir, config.workspacesDir, paths.uploads, paths.reviews]) {
  fs.mkdirSync(dir, { recursive: true });
}

export function reviewDir(id) {
  return path.join(paths.reviews, id);
}

export function workspaceDir(id) {
  return path.join(config.workspacesDir, id);
}
