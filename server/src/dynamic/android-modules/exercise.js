/**
 * Scripted app exercise plan.
 *
 * A module that only runs monkey cannot prove a code path was exercised. This
 * plan launches the app, waits for the process, opens exported deep links, and
 * runs a bounded interaction pass before traffic/module probes. The runner
 * executes these steps and records their coverage.
 */

function componentClass(packageName, name) {
  const text = String(name || "");
  if (!text) return "";
  const short = packageName && text.startsWith(`${packageName}.`) ? text.slice(packageName.length) : text;
  return `${packageName}/${short}`;
}

function deepLinkUris(apk = {}) {
  const uris = [];
  for (const group of ["activities", "services", "receivers"]) {
    for (const item of Array.isArray(apk?.components?.[group]) ? apk.components[group] : []) {
      if (!item?.exported) continue;
      for (const filter of Array.isArray(item.intent_filters) ? item.intent_filters : []) {
        for (const data of Array.isArray(filter.data) ? filter.data : []) {
          if (!data?.scheme || !data?.host) continue;
          const uri = `${data.scheme}://${data.host}${data.path || data.pathPrefix || "/"}`;
          if (!uris.includes(uri)) uris.push(uri);
        }
      }
    }
  }
  return uris.slice(0, 4);
}

export function buildExercisePlan({ apk = {}, framework = "android", credentials = null } = {}) {
  const packageName = String(apk?.package || "");
  if (!packageName) return { steps: [], coverage: "not_applicable", reason: "Package name is unavailable." };
  const steps = [];
  const launcher = (apk?.components?.activities || []).find((item) => (
    Array.isArray(item.intent_filters)
    && item.intent_filters.some((filter) => (
      (filter.actions || []).includes("android.intent.action.MAIN")
      && (filter.categories || []).includes("android.intent.category.LAUNCHER")
    ))
  ));
  if (launcher) {
    steps.push({
      id: "exercise:launch",
      label: "Launch the app",
      argv: ["shell", "am", "start", "-W", "-n", componentClass(packageName, launcher.name)],
      timeoutMs: 15000,
    });
  } else {
    steps.push({ id: "exercise:launch", label: "Launch the app", argv: ["shell", "monkey", "-p", packageName, "1"], timeoutMs: 15000 });
  }
  steps.push({ id: "exercise:wait", label: "Wait for the first frame", sleep: 2500 });
  if (credentials && (credentials.username || credentials.password)) {
    steps.push({
      id: "exercise:login",
      type: "login",
      label: "Authenticate with stored credentials",
      safety: "state_changing",
    });
    steps.push({ id: "exercise:login-wait", label: "Wait for the authenticated session", sleep: 2500 });
  }
  const uris = deepLinkUris(apk);
  for (const [index, uri] of uris.entries()) {
    steps.push({
      id: `exercise:deep-link:${index}`,
      label: `Open ${uri}`,
      argv: ["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", uri],
      timeoutMs: 15000,
      deepLink: uri,
    });
    steps.push({ id: `exercise:deep-link-wait:${index}`, label: "Wait after deep link", sleep: 1200 });
  }
  steps.push({
    id: "exercise:interact",
    label: "Exercise visible UI",
    argv: ["shell", "monkey", "-p", packageName, "--throttle", "35", "-v", "60"],
    timeoutMs: 60000,
  });
  steps.push({ id: "exercise:settle", label: "Let network and storage settle", sleep: 2000 });
  return {
    steps,
    coverage: "planned",
    framework,
    deep_links: uris,
    reason: "Launch, deep links, and bounded UI interaction are exercised before module probes.",
  };
}
