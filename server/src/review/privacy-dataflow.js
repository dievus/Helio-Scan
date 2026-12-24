import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "coverage", ".next", ".nuxt", "vendor",
  "target", ".venv", "venv", "__pycache__", ".review", ".review-evidence", "_decompiled",
]);

const TRACKING_SDKS = [
  ["Google Analytics", /com\.google\.android\.gms\.analytics|firebase-analytics|GoogleAnalytics/i],
  ["Firebase Analytics", /com\.google\.firebase\.analytics|FirebaseAnalytics/i],
  ["Firebase Crashlytics", /com\.google\.firebase\.crashlytics|FirebaseCrashlytics|com\.crashlytics/i],
  ["Facebook App Events", /com\.facebook\.appevents|FBSDKAppEvents|FacebookSdk/i],
  ["AppsFlyer", /com\.appsflyer|AppsFlyerLib/i],
  ["Adjust", /com\.adjust\.sdk|Adjust\.appDidLaunch/i],
  ["Mixpanel", /com\.mixpanel|MixpanelAPI|Mixpanel\.mainInstance/i],
  ["Amplitude", /com\.amplitude|Amplitude\.getInstance/i],
  ["Segment", /com\.segment|Analytics\.with\(/i],
  ["Braze", /com\.braze|Appboy/i],
  ["OneSignal", /com\.onesignal|OneSignal\.initWithLaunchOptions/i],
  ["Branch", /io\.branch|Branch\.getInstance/i],
  ["Google Mobile Ads", /com\.google\.android\.gms\.ads|GADBannerView|GADInterstitialAd/i],
  ["AppLovin", /com\.applovin|ALSdk/i],
  ["ironSource", /com\.ironsource|IronSource/i],
  ["Unity Ads", /com\.unity3d\.ads|UnityAds/i],
  ["Vungle", /com\.vungle|VungleSDK/i],
];

const SENSITIVE_PERMISSIONS = [
  ["fine location", /ACCESS_FINE_LOCATION/i],
  ["coarse location", /ACCESS_COARSE_LOCATION/i],
  ["contacts", /READ_CONTACTS|WRITE_CONTACTS/i],
  ["SMS", /READ_SMS|RECEIVE_SMS|SEND_SMS/i],
  ["call log", /READ_CALL_LOG|WRITE_CALL_LOG/i],
  ["microphone", /RECORD_AUDIO/i],
  ["camera", /CAMERA/i],
  ["phone state", /READ_PHONE_STATE|READ_PHONE_NUMBERS/i],
  ["body sensors", /BODY_SENSORS/i],
  ["calendar", /READ_CALENDAR|WRITE_CALENDAR/i],
  ["external storage", /READ_EXTERNAL_STORAGE|WRITE_EXTERNAL_STORAGE/i],
];

const CONSENT = /consent|gdpr|ccpa|trackingAuthorization|AppTrackingTransparency|NSUserTrackingUsageDescription|privacy manifest|PrivacyInfo/i;

function walk(root) {
  const files = [];
  const stack = [root];
  while (stack.length && files.length < 40000) {
    const dir = stack.pop();
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) stack.push(full);
      } else if (entry.isFile()) {
        files.push(full);
      }
    }
  }
  return files;
}

function read(file, max = 4 * 1024 * 1024) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > max) return null;
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

function relative(repo, file) {
  return path.relative(repo, file).split(path.sep).join("/");
}

function lineAt(text, pattern) {
  const lines = String(text || "").split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    if (pattern.test(lines[index])) return { line: index + 1, excerpt: lines[index].trim().slice(0, 300) };
  }
  return { line: 1, excerpt: "" };
}

function finding({ repo, file, line, excerpt, ruleId, severity, title, impact, recommendation, confidence = "medium" }) {
  return {
    rule_id: ruleId,
    severity,
    category: "privacy",
    title,
    impact,
    evidence: [{
      path: relative(repo, file),
      line_start: line,
      line_end: line,
      excerpt,
      claim: "The mobile manifest and source references were correlated.",
    }],
    recommendation,
    effort: "M",
    owner: "Privacy",
    verification: "Confirm the SDK data collection, consent flow, and disclosure in the privacy notice.",
    confidence,
    status: "needs_validation",
  };
}

export function privacyDataflowFindings(repo) {
  if (!repo) return [];
  const files = walk(repo);
  const manifest = files.find((file) => /AndroidManifest\.xml$/i.test(file));
  const manifestText = manifest ? read(manifest) : "";
  const infoPlist = files.find((file) => /Info\.plist$/i.test(file));
  const infoText = infoPlist ? read(infoPlist) : "";
  const privacyManifest = files.find((file) => /PrivacyInfo\.xcprivacy$/i.test(file));
  const privacyText = privacyManifest ? read(privacyManifest) : "";
  const sourceText = files
    .filter((file) => /\.(?:kt|java|swift|m|mm|js|ts|tsx|jsx|xml|plist)$/i.test(file))
    .map((file) => read(file) || "")
    .join("\n");
  if (!manifestText && !infoText && !sourceText) return [];

  const sdks = TRACKING_SDKS.filter(([, pattern]) => pattern.test(sourceText)).map(([name]) => name);
  if (!sdks.length) return [];

  const permissions = SENSITIVE_PERMISSIONS
    .filter(([, pattern]) => pattern.test(manifestText))
    .map(([name]) => name);
  const hasConsent = CONSENT.test(sourceText) || CONSENT.test(privacyText);
  const cleartext = /usesCleartextTraffic\s*=\s*"true"/i.test(manifestText);
  const trackingDescription = /NSUserTrackingUsageDescription/i.test(infoText);

  const findings = [];
  for (const sdk of sdks.slice(0, 8)) {
    if (!hasConsent && permissions.length) {
      findings.push(finding({
        repo,
        file: manifest || infoPlist || files[0],
        line: manifest ? lineAt(manifestText, new RegExp(permissions[0].replace(/\s+/g, ".*"), "i")).line : 1,
        excerpt: `${sdk} + ${permissions.slice(0, 4).join(", ")}`,
        ruleId: "det.privacy.tracking_without_consent",
        severity: permissions.some((permission) => /location|contacts|SMS|call log|microphone|body sensors/.test(permission)) ? "high" : "medium",
        title: `Tracking SDK ${sdk} runs alongside sensitive permissions without a visible consent control`,
        impact: `${sdk} can collect identifiers or usage data while the app also requests ${permissions.slice(0, 4).join(", ")}. No consent, ATT, or privacy-manifest control was visible in the reviewed source.`,
        recommendation: "Gate SDK initialization on explicit consent, document the data flow in the privacy notice, and provide an opt-out that actually stops collection.",
      }));
    }
    if (cleartext) {
      findings.push(finding({
        repo,
        file: manifest,
        line: lineAt(manifestText, /usesCleartextTraffic/i).line,
        excerpt: "usesCleartextTraffic=\"true\"",
        ruleId: "det.privacy.tracking_cleartext",
        severity: "high",
        title: `Tracking SDK ${sdk} can transmit over cleartext HTTP`,
        impact: "The app allows cleartext traffic and includes a tracking SDK. Identifiers and behavioral data can be intercepted or modified on the network.",
        recommendation: "Disable cleartext traffic and enforce certificate pinning or a network security configuration for SDK endpoints.",
      }));
    }
    if (/firebase|facebook|appsflyer|adjust|mixpanel|amplitude|segment|braze|onesignal|branch/i.test(sdk) && infoPlist && !trackingDescription) {
      findings.push(finding({
        repo,
        file: infoPlist,
        line: lineAt(infoText, /<key>/i).line,
        excerpt: "Info.plist without NSUserTrackingUsageDescription",
        ruleId: "det.privacy.att_description_missing",
        severity: "medium",
        title: `iOS tracking SDK ${sdk} has no NSUserTrackingUsageDescription`,
        impact: "The app includes a tracking SDK but the Info.plist does not declare a tracking usage description. ATT prompts and App Store privacy disclosures may be incomplete.",
        recommendation: "Add NSUserTrackingUsageDescription, request authorization before tracking, and update the App Store privacy answers.",
      }));
    }
  }
  return findings;
}
