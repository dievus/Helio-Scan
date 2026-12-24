// Exported components from ad/analytics/tracking SDKs are noise for reachability
// and injection probes. Bundled functional library components remain part of
// the shipped package when they are exported without a permission (for example
// Compose PreviewActivity, image cropper, or file provider helpers).
export const NOISE_COMPONENT_RE = /(?:facebook\.ads|facebook\.appevents|facebook\.internal|facebook\.marketing|facebook\.FacebookContentProvider|facebook\.CurrentAccessToken|facebook\.AuthenticationToken|google\.android\.gms\.ads|google\.android\.gms\.measurement|firebase\.analytics|firebase\.crashlytics|bytedance|vungle|mbridge|applovin|unity3d|appsflyer|adjust|mixpanel|amplitude|segment|bugsnag|newrelic|crashlytics|sentry|onesignal)/i;

function appPackageRoot(packageName) {
  const parts = String(packageName || "").split(".").filter(Boolean);
  return parts.length >= 2 ? `${parts[0]}.${parts[1]}` : String(packageName || "");
}

export function isNoiseComponent(item) {
  const name = String(typeof item === "string" ? item : item?.name || "").trim();
  return !name || NOISE_COMPONENT_RE.test(name);
}

export function isAppOwnedComponent(apk, item) {
  const name = String(typeof item === "string" ? item : item?.name || "").trim();
  if (!name) return false;
  const packageName = String(apk?.package || "");
  const root = appPackageRoot(packageName);
  if (packageName && (name === packageName || name.startsWith(`${packageName}.`))) return true;
  // Xamarin/MAUI and some obfuscators generate app-owned crc/mono classes.
  if (/^(?:crc|mono)[0-9a-z_.]/i.test(name)) return true;
  if (root && name.startsWith(`${root}.`)) return true;
  return false;
}

export function isReachableExportedComponent(apk, item) {
  const name = String(item?.name || "").trim();
  if (!name || NOISE_COMPONENT_RE.test(name)) return false;
  // App-owned components are checked even when permission-protected so the
  // scan can verify that protection. Bundled library components are checked
  // when they are exported without a permission, because any app can reach
  // them directly; signature-protected SDK internals are not reachable.
  if (isAppOwnedComponent(apk, item)) return true;
  return !item?.permission;
}
