const SYSTEM_NOISE_TAGS = new Set([
  "Telecom", "WifiService", "WifiConfigManager", "PasspointManager", "PackageManager",
  "CarrierSvcBindHelper", "MediaProvider", "MediaGrants", "StorageManagerService",
  "PermissionManager", "Role", "ConditionProviders", "BackupManagerService",
  "RollbackManager", "SdkSandboxManager", "SafetyLabelChangedBroadcastReceiver",
  "NotificationService", "PersistedStoragePackageUninstalledReceiver", "libprocessgroup",
  "TaskPersister", "WindowOnBackDispatcher", "InputManager-JNI", "ActivityManager",
  "CoreBackPreview", "ziparchive", "ActivityTaskManager", "nativeloader",
  "GraphicsEnvironment", "CompatibilityChangeReporter", "ApplicationLoaders",
  "InputReader", "BpBinder", "app_process", "AndroidRuntime", "System",
  "MediaPlayerList", "Searchables", "TextServicesManagerService",
  "VoiceInteractionManager", "RoleService", "DocumentManagerRoleBehavior",
  "InCallController", "CarModeTracker", "WindowManager", "WindowManagerShell", "Monkey", "SplashScreenExceptionList",
]);

export function shannonEntropy(value) {
  const text = String(value || "");
  if (!text) return 0;
  const counts = new Map();
  for (const character of text) counts.set(character, (counts.get(character) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const probability = count / text.length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

export function redactCandidate(value) {
  const text = String(value || "");
  if (text.length <= 6) return "******";
  return `${text.slice(0, 2)}${"*".repeat(Math.max(4, text.length - 4))}${text.slice(-2)}`;
}

export function parseLogcatLine(line) {
  const match = String(line || "").match(/^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+(\d+)\s+(\d+)\s+[VDIWEF]\s+(.*?)\s*:\s?(.*)$/);
  if (!match) return null;
  return { pid: match[1], tag: match[3].trim(), message: match[4] };
}

export function appLogcat(lines, packageName, pids) {
  const pidSet = new Set(pids.filter(Boolean));
  const shortName = String(packageName || "").split(".").pop().toLowerCase();
  const parsed = lines.map((line) => ({ line, parsed: parseLogcatLine(line) })).filter((item) => item.parsed);
  let selected = parsed.filter(({ parsed: item }) => pidSet.has(item.pid));
  if (!selected.length && shortName) {
    selected = parsed.filter(({ parsed: item }) => item.tag.toLowerCase().includes(shortName) && !SYSTEM_NOISE_TAGS.has(item.tag));
  }
  if (!selected.length && packageName) {
    selected = parsed.filter(({ line, parsed: item }) => line.includes(packageName) && !SYSTEM_NOISE_TAGS.has(item.tag));
  }
  return {
    lines: selected.map((item) => item.line),
    parsed: selected.map((item) => item.parsed),
  };
}

export function findLogcatCandidates(entries, packageName) {
  const candidates = [];
  // Only key/value pairs with an explicit credential key are candidates.
  // Bare "session" and "key" words are identifiers, not secrets.
  const keyword = /\b(password|passwd|pwd|secret|token|session[_-]?token|api[_-]?key|apikey|cookie|authorization|credential)\b\s*[:=]\s*["']?([^\s"',;]{6,})/i;
  const tokenPattern = /[A-Za-z0-9._@!#$%^&*+\/=-]{12,}/g;
  // Status lines from Firebase, Crashlytics, GMS, and the framework mention
  // sessions/tokens but never contain credentials.
  const noiseMessage = /removeAppToken|non-existing token|ActivityRecord\{|has not backgrounded yet|Initializing Firebase|Notified CRASHLYTICS|SERVICE_VERSION_UPDATE_REQUIRED|clientMethodKey|FirebaseApp initialization|Dependency to CRASHLYTICS|device unlocked: initializing|Subscriber CRASHLYTICS|Considering local module|Selected local version|received application context|Firebase Sessions/i;
  for (const entry of entries) {
    const message = entry.message || "";
    // Framework lifecycle messages mention "token" but are not credentials.
    if (SYSTEM_NOISE_TAGS.has(entry.tag)) continue;
    if (noiseMessage.test(message)) continue;
    const match = message.match(keyword);
    if (match) {
      candidates.push({
        tag: entry.tag,
        kind: "keyword",
        reason: `Log line contains ${match[1]}.`,
        value: redactCandidate(match[2]),
        // The raw value is required for encrypted vault capture. The masked
        // value is only for display.
        rawValue: match[2],
        line: message.slice(0, 300),
      });
    } else if (/\b(password|passwd|pwd|secret|token|session[_-]?token|api[_-]?key|apikey|cookie|authorization|credential)\b/i.test(message)) {
      for (const token of message.match(tokenPattern) || []) {
        if (token.length < 12 || token.length > 120) continue;
        // Crashlytics session IDs, UUIDs, and other hex identifiers are not
        // credentials and should not fill the vault.
        if (/^[0-9a-f-]{12,}$/i.test(token)) continue;
        if (/^(?:com|android|java|org|net|io)\b/.test(token)) continue;
        if (/\.(?:java|so|apk|dex|xml|json)$/i.test(token)) continue;
        if (/^(?:[0-9a-f]{8,}|[0-9.]+|https?:|content:)/i.test(token)) continue;
        if (token === packageName) continue;
        const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(token)).length;
        if (classes < 3 || shannonEntropy(token) < 4) continue;
        candidates.push({
          tag: entry.tag,
          kind: "high-entropy",
          reason: "Log line contains a high-entropy token that may be a credential or session value.",
          value: redactCandidate(token),
          rawValue: token,
          line: message.slice(0, 300),
        });
        break;
      }
    }
    if (candidates.length >= 5) break;
  }
  return candidates;
}
