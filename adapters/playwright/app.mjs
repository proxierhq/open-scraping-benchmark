/**
 * Playwright Chromium adapter (headless default, 1280x720 viewport).
 */

import { chromium } from "playwright";
import {
  filterHeadersSubset,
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
  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 720 },
      ignoreHTTPSErrors: true,
    });
    const page = await context.newPage();

    const response = await page.goto(req.url, {
      waitUntil: "domcontentloaded",
      timeout: req.timeout_ms,
    });

    // Brief best-effort settle for client-rendered content without exceeding timeout budget.
    const settleMs = Math.min(3000, Math.max(500, Math.floor(req.timeout_ms / 4)));
    await page.waitForLoadState("networkidle", { timeout: settleMs }).catch(() => {});

    const html = await page.content();
    const title = await page.title().catch(() => "");
    const headersSubset = filterHeadersSubset(response?.headers(), req.proxy_url);

    let screenshotBytes = null;
    if (req.capture_screenshot) {
      try {
        screenshotBytes = await page.screenshot({
          type: "png",
          fullPage: false,
          timeout: Math.min(5000, req.timeout_ms),
        });
      } catch {
        screenshotBytes = null;
      }
    }

    return {
      http_status: response ? response.status() : 0,
      final_url: page.url() || req.url,
      title,
      content_type: headersSubset["content-type"] || "",
      body_bytes: Buffer.byteLength(html, "utf8"),
      headers_subset: headersSubset,
      html,
      screenshot_bytes: screenshotBytes,
    };
  } finally {
    await browser.close().catch(() => {});
  }
}

serveAdapter({
  adapterSlug: "playwright",
  scrapeFn: scrape,
  supportsScreenshots: true,
  toolVersion: resolvePackageVersion("playwright"),
});
