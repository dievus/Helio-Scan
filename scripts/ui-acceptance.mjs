#!/usr/bin/env node
// Browser acceptance for the operator UI. This runs inside the web-runner
// image, which ships Chromium and Playwright, against the deployed web app.
//
// It checks the flows that static tests cannot: sign-in, Playground external
// device listing without a remote-screen pane, the collapsed validation plan,
// and the absence of server errors or uncaught page errors while navigating.
import { chromium } from "playwright";

const baseUrl = String(process.env.UI_BASE_URL || "https://web").replace(/\/+$/, "");
const email = String(process.env.UI_EMAIL || "").trim();
const password = String(process.env.UI_PASSWORD || "");
const reviewId = String(process.env.UI_REVIEW_ID || "").trim();
const externalSerial = String(process.env.UI_EXPECT_EXTERNAL_SERIAL || "").trim();
const headless = process.env.UI_HEADLESS !== "0";

const failures = [];
const consoleErrors = [];
const httpErrors = [];
const notes = [];

function check(condition, message) {
  if (!condition) failures.push(message);
}

const browser = await chromium.launch({ headless });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 1000 } });
const page = await context.newPage();

page.on("console", (message) => {
  if (message.type() === "error") consoleErrors.push(message.text());
});
page.on("pageerror", (error) => consoleErrors.push(`pageerror: ${error.message}`));
page.on("response", (response) => {
  if (response.status() >= 500) httpErrors.push(`${response.status()} ${response.request().method()} ${response.url()}`);
});

try {
  await page.goto(baseUrl, { waitUntil: "domcontentloaded", timeout: 30000 });
  await page.getByRole("heading", { name: /sign in to/i }).waitFor({ timeout: 20000 });
  await page.locator('input[type="email"]').fill(email);
  await page.locator('input[type="password"]').fill(password);
  await page.locator("form").getByRole("button", { name: /^sign in$/i }).click();
  await page.getByRole("button", { name: /^dashboard$/i }).waitFor({ timeout: 30000 });
  notes.push("signed in");

  await page.getByRole("button", { name: /^playground$/i }).click();
  await page.getByText("External devices", { exact: true }).waitFor({ timeout: 15000 });
  notes.push("playground opened");

  const bodyText = await page.locator("body").innerText();
  check(/External devices/.test(bodyText), "Playground does not render the external devices section.");
  check(!/No host port\. Recreate this device/.test(bodyText), "Playground renders the stale host-port error for an external device.");

  // A deleted external session must not stay in a floating device window.
  const staleTitles = await page.locator(".floating-device").evaluateAll((nodes) => (
    nodes.map((node) => node.textContent || "").filter((text) => /No Android package name is available/.test(text))
  ));
  check(staleTitles.length === 0, "A floating Playground window still shows the deleted-device package error.");

  if (externalSerial) {
    // The external device comes from the configured ADB server; it must be
    // listed without a create-device step. Open it and confirm the card has no
    // unsupported screen surface.
    const row = page.locator(".device-pool-row", { hasText: externalSerial }).first();
    await row.waitFor({ timeout: 20000 });
    notes.push(`external device listed (${externalSerial})`);
    await row.getByRole("button", { name: /^(open|connect)$/i }).click();
    const card = page.locator(".floating-device", { hasText: externalSerial }).first();
    await card.waitFor({ timeout: 30000 });
    await page.waitForTimeout(1500);
    check(await card.locator(".device-screen-wrap").count() === 0, "External Playground card renders a remote screen pane.");
    const cardText = await card.innerText();
    check(!/Detach screen|Type on device/i.test(cardText), "External Playground card renders screen/keypad controls.");
    check(!/No host port\. Recreate this device/i.test(cardText), "External Playground card shows the stale host-port error.");
    notes.push("external card hides screen controls");
    await card.getByRole("button", { name: /^close$/i }).first().click().catch(() => null);
  }

  if (reviewId) {
    await page.goto(`${baseUrl}/#review/${encodeURIComponent(reviewId)}`, { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(4000);
    const plans = page.locator("details", { has: page.locator("summary", { hasText: "Validation plan" }) });
    const planCount = await plans.count();
    if (planCount > 0) {
      let openCount = 0;
      for (let index = 0; index < planCount; index += 1) {
        if (await plans.nth(index).evaluate((node) => node.hasAttribute("open"))) openCount += 1;
      }
      check(openCount === 0, `Validation plan details start expanded (${openCount}/${planCount}).`);
      notes.push(`validation plan collapsed (${planCount} block(s))`);
    } else {
      notes.push("no validation plan block on this review");
    }
  }
} catch (error) {
  failures.push(String(error?.message || error));
} finally {
  await context.close();
  await browser.close();
}

const ignoredConsole = consoleErrors.filter((line) => (
  // Chromium logs every non-2xx network response. HTTP failures are asserted
  // separately with their URL and status.
  !/Failed to load resource/.test(line)
));
check(httpErrors.length === 0, `Server errors during UI navigation: ${httpErrors.slice(0, 5).join(" | ")}`);
check(ignoredConsole.length === 0, `Console errors during UI navigation: ${ignoredConsole.slice(0, 5).join(" | ")}`);

console.log(JSON.stringify({ base_url: baseUrl, notes, failures, console_errors: consoleErrors, http_errors: httpErrors }, null, 2));
process.exit(failures.length ? 1 : 0);
