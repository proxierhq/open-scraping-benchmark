/**
 * Playwright adapter (Chromium headless default).
 */

import { chromium } from "playwright";
import {
  navigateAndCapturePlaywright,
  parseProxyUrl,
  resolvePackageVersion,
  serveAdapter,
} from "./_shared/node_runtime.mjs";

async function scrape(req) {
  const launchOptions = {
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  };
  const proxy = parseProxyUrl(req.proxy_url);
  if (proxy) {
    launchOptions.proxy = proxy;
  }

  const browser = await chromium.launch(launchOptions);
  let context = null;
  try {
    context = await browser.newContext({
      viewport: { width: 1280, height: 720 },
      ignoreHTTPSErrors: true,
    });
    const page = await context.newPage();
    return await navigateAndCapturePlaywright(page, req);
  } finally {
    if (context) {
      await context.close().catch(() => {});
    }
    await browser.close().catch(() => {});
  }
}

serveAdapter({
  adapterSlug: "playwright",
  scrapeFn: scrape,
  supportsScreenshots: true,
  toolVersion: resolvePackageVersion("playwright"),
});
