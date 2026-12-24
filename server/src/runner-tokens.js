/**
 * Fail closed when a runner URL is configured without an auth token.
 */
export function missingRunnerToken(envPrefix, url, token) {
  if (!url) return null;
  if (String(token || "").trim()) return null;
  return `${envPrefix}_URL is set (${url}) but ${envPrefix}_TOKEN is empty. Set a strong token in .env (start.ps1 / start.sh generate one).`;
}

export function assertRunnerTokens(config) {
  const checks = [
    ["ANDROID_RUNNER", config.androidRunnerUrl, config.androidRunnerToken],
    ["BROWSER_RUNNER", config.browserRunnerUrl, config.browserRunnerToken],
    ["WEB_RUNNER", config.webRunnerUrl, config.webRunnerToken],
  ];
  const errors = [];
  for (const [prefix, url, token] of checks) {
    const message = missingRunnerToken(prefix, url, token);
    if (message) errors.push(message);
  }
  return errors;
}
