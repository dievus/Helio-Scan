// Keep this in sync with server/src/dynamic/binder-reply.js. A Binder exception
// is serialized into the reply Parcel but is not application data.
const BINDER_FRAMEWORK_ERROR = /Bad magic number for Bundle|Unknown URI type|BadParcelableException|IllegalArgumentException|IllegalStateException|SecurityException|RemoteException|NullPointerException|Parcelable|unparcel|Bad magic|Unknown URI/i;

export function binderReplyReturnedData(transaction) {
  if (!transaction || transaction.data_returned !== true) return false;
  if (transaction.exception || transaction.security_exception || transaction.error) return false;
  const excerpt = String(transaction.reply_excerpt || "")
    .replace(/\./g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (excerpt.length < 4) return false;
  if (BINDER_FRAMEWORK_ERROR.test(excerpt)) return false;
  return /[A-Za-z0-9_@.-]{4,}/.test(excerpt);
}

export function binderProbeReturnedData(probe) {
  if (!probe || typeof probe !== "object") return false;
  if (Array.isArray(probe.steps)) {
    return probe.steps.some((step) => {
      const op = String(step?.operation || "");
      return (op === "probe_service" || op === "bind_service") && binderProbeReturnedData(step?.result);
    });
  }
  const transactions = Array.isArray(probe.transactions) ? probe.transactions : [];
  return transactions.some(binderReplyReturnedData);
}

export function binderProbeDescriptor(probe) {
  return String(probe?.descriptor || "").trim();
}

export function isAndroidAutoBinderProbe(probe) {
  return /^androidx\.car\.app\./i.test(binderProbeDescriptor(probe));
}

export function binderRejectedCount(probe) {
  const transactions = Array.isArray(probe?.transactions) ? probe.transactions : [];
  return transactions.filter((item) => item?.exception || item?.security_exception || item?.error).length;
}
