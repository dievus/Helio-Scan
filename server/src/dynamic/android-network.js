import {
  cmsDeliveryCredentialContext,
  cmsDeliveryCredentialContextForEntry,
} from "../net/cms-credentials.js";

const BACKGROUND_NETWORK_HOSTS = new Set([
  "connectivitycheck.gstatic.com",
  "connectivitycheck.android.com",
  "clients3.google.com",
  "android.clients.google.com",
  "play.googleapis.com",
  "mtalk.google.com",
]);

function hostOf(observation) {
  const explicit = String(observation?.host || "").trim().toLowerCase();
  if (explicit) return explicit;
  try {
    return new URL(String(observation?.url || "")).host.toLowerCase();
  } catch {
    return "";
  }
}

function pathOf(observation) {
  try {
    return new URL(String(observation?.url || "")).pathname;
  } catch {
    return "";
  }
}

// Connectivity probes and Play services requests belong to the device, not
// the app under test. They must never confirm a network exposure.
export function isBackgroundNetworkObservation(observation) {
  const host = hostOf(observation);
  if (!host) return false;
  if (BACKGROUND_NETWORK_HOSTS.has(host)) return true;
  const pathname = pathOf(observation);
  if (/(?:^|\/)(?:generate|gen)_204$/.test(pathname)) return true;
  if (host === "android.googleapis.com" && pathname === "/auth/devicekey") return true;
  return false;
}

export function networkCredentialExposure(module = {}) {
  const observations = Array.isArray(module.observations) ? module.observations : [];
  const sensitive = Array.isArray(module.sensitive) ? module.sensitive : [];
  const cleartext = observations.filter((item) => item.cleartext || /^http:\/\//i.test(String(item.url || "")));
  const httpsAuth = observations.filter((item) => item.auth && !item.cleartext && !/^http:\/\//i.test(String(item.url || "")));
  const cmsAuth = httpsAuth.filter((item) => Boolean(cmsDeliveryCredentialContext(item.url || item.host)));
  const sessionAuth = httpsAuth.filter((item) => !cmsDeliveryCredentialContext(item.url || item.host));
  const urlSecretEntries = sensitive.filter((item) => (
    /url parameter/i.test(String(item.metadata?.location || ""))
    && looksLikeCredentialEntry(item)
  ));
  const cmsUrlSecrets = urlSecretEntries.filter((item) => Boolean(cmsDeliveryCredentialContextForEntry(item)));
  const nonCmsUrlSecrets = urlSecretEntries.filter((item) => !cmsDeliveryCredentialContextForEntry(item));
  const cmsEntries = sensitive.filter((item) => Boolean(cmsDeliveryCredentialContextForEntry(item)));
  const cmsContexts = new Map();
  for (const item of [...cmsAuth, ...cmsEntries]) {
    const context = cmsDeliveryCredentialContext(item.url || item.host || item.metadata?.host || item);
    if (context && !cmsContexts.has(context.host)) cmsContexts.set(context.host, context);
  }
  return {
    observations,
    sensitive,
    cleartext,
    httpsAuth,
    cmsAuth,
    sessionAuth,
    urlSecretEntries,
    cmsUrlSecrets,
    nonCmsUrlSecrets,
    cmsEntries,
    cmsContexts: [...cmsContexts.values()],
  };
}

function looksLikeCredentialEntry(entry) {
  if (!entry || typeof entry !== "object") return false;
  const location = String(entry.metadata?.location || "").toLowerCase();
  if (/response body|response header/i.test(location)) return false;
  return true;
}

export function normalizeNetworkModuleResult(module) {
  if (!module || module.id !== "network") return module;
  const observations = Array.isArray(module.observations) ? module.observations : [];
  const keptObservations = observations.filter((item) => !isBackgroundNetworkObservation(item));
  const ignored = observations.length - keptObservations.length;
  if (!ignored) {
    const exposure = networkCredentialExposure(module);
    return {
      ...module,
      session_auth_https_count: exposure.sessionAuth.length,
      cms_delivery_auth_count: exposure.cmsAuth.length,
      cms_url_secret_count: exposure.cmsUrlSecrets.length,
    };
  }

  const sensitive = (Array.isArray(module.sensitive) ? module.sensitive : [])
    .filter((item) => !isBackgroundNetworkObservation(item));
  const impact = (Array.isArray(module.impact) ? module.impact : [])
    .filter((item) => !isBackgroundNetworkObservation(item));
  const cleartext = keptObservations.filter((item) => item.cleartext || /^http:\/\//i.test(String(item.url || "")));
  const httpsAuth = keptObservations.filter((item) => item.auth && !item.cleartext && !/^http:\/\//i.test(String(item.url || "")));
  const exposure = networkCredentialExposure({ observations: keptObservations, sensitive });
  const urlSecrets = sensitive.filter((item) => item.metadata?.location === "URL parameter");
  const status = cleartext.length || urlSecrets.length || impact.length
    ? "confirmed"
    : keptObservations.length
      ? "not_reproduced"
      : "inconclusive";
  const reason = keptObservations.length
    ? (ignored
      ? `Captured ${keptObservations.length} application request${keptObservations.length === 1 ? "" : "s"}; ignored ${ignored} system/background request${ignored === 1 ? "" : "s"} (connectivity checks and Play services).`
      : `Captured ${keptObservations.length} application request${keptObservations.length === 1 ? "" : "s"}.`)
    : `No application traffic was captured${ignored ? `; ignored ${ignored} system/background request${ignored === 1 ? "" : "s"} (connectivity checks and Play services)` : ""}. The app may not perform network requests, may use certificate pinning, or may bypass the proxy.`;
  return {
    ...module,
    status,
    reason,
    observations: keptObservations,
    sensitive,
    impact,
    cleartext_count: cleartext.length,
    auth_https_count: httpsAuth.length,
    session_auth_https_count: exposure.sessionAuth.length,
    cms_delivery_auth_count: exposure.cmsAuth.length,
    url_secret_count: urlSecrets.length,
    cms_url_secret_count: exposure.cmsUrlSecrets.length,
    tls_failures: keptObservations.filter((item) => item.error).length,
    system_noise_count: ignored,
  };
}

export function countAndroidModuleStatuses(modules = []) {
  const counts = { total: modules.length, confirmed: 0, not_reproduced: 0, inconclusive: 0, skipped: 0, failed: 0 };
  for (const module of modules) {
    if (counts[module?.status] != null) counts[module.status] += 1;
  }
  return counts;
}
