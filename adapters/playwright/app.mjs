/**
 * Playwright adapter (real Google Chrome, persistent context, headed via Xvfb).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright";
import {
  DEFAULT_TIMEOUT_MS,
  navigateAndCapturePlaywright,
  parseProxyUrl,
  resolvePackageVersion,
  serveAdapter,
} from "./_shared/node_runtime.mjs";

async function scrape(req) {
  const timeoutMs = Math.max(50, Number(req.timeout_ms) || DEFAULT_TIMEOUT_MS);
  const deadlineMs = Date.now() + timeoutMs;
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "proxier-playwright-"));
  const launchOptions = {
    channel: "chrome",
    headless: false,
    noViewport: true,
    ignoreHTTPSErrors: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--window-size=1280,720"],
  };
  const proxy = parseProxyUrl(req.proxy_url);
  if (proxy) {
    launchOptions.proxy = proxy;
  }

  let context = null;
  try {
    context = await chromium.launchPersistentContext(userDataDir, launchOptions);
    const pages = context.pages();
    const page = pages.length > 0 ? pages[0] : await context.newPage();
    return await navigateAndCapturePlaywright(page, req, { deadlineMs });
  } finally {
    if (context) {
      await context.close().catch(() => {});
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

serveAdapter({
  adapterSlug: "playwright",
  scrapeFn: scrape,
  supportsScreenshots: true,
  toolVersion: resolvePackageVersion("playwright"),
});
