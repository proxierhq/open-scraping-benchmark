/**
 * Crawlee adapter (PlaywrightCrawler with BrowserPool fingerprints, headed via Xvfb).
 */

import { Configuration, PlaywrightCrawler, ProxyConfiguration } from "crawlee";
import {
  DEFAULT_TIMEOUT_MS,
  attachMainFrameResponseTracker,
  navigateAndCapturePlaywright,
  resolvePackageVersion,
  serveAdapter,
} from "./_shared/node_runtime.mjs";

async function scrape(req) {
  const timeoutMs = Math.max(5000, Number(req.timeout_ms) || DEFAULT_TIMEOUT_MS);
  const deadlineMs = Date.now() + timeoutMs;
  const timeoutSecs = Math.max(5, Math.ceil(timeoutMs / 1000));
  const memoryMbytes = Number.parseInt(process.env.CRAWLEE_MEMORY_MBYTES || "3600", 10) || 3600;
  const config = new Configuration({
    persistStorage: false,
    memoryMbytes,
  });

  let captured = null;
  let capturedErr = null;
  let tracker = null;
  let trackedPage = null;

  const proxyConfiguration = req.proxy_url
    ? new ProxyConfiguration({ proxyUrls: [req.proxy_url] })
    : undefined;

  const crawler = new PlaywrightCrawler(
    {
      headless: false,
      maxConcurrency: 1,
      maxRequestRetries: 0,
      maxSessionRotations: 0,
      retryOnBlocked: false,
      sessionPoolOptions: { blockedStatusCodes: [] },
      useSessionPool: false,
      navigationTimeoutSecs: timeoutSecs,
      requestHandlerTimeoutSecs: timeoutSecs + 15,
      proxyConfiguration,
      launchContext: {
        launchOptions: {
          args: ["--no-sandbox", "--disable-dev-shm-usage"],
        },
      },
      browserPoolOptions: {
        useFingerprints: true,
      },
      preNavigationHooks: [
        async ({ page }, gotoOptions) => {
          trackedPage = page;
          tracker = attachMainFrameResponseTracker(page);
          await page.setViewportSize({ width: 1280, height: 720 }).catch(() => {});
          if (gotoOptions && typeof gotoOptions === "object") {
            gotoOptions.waitUntil = "load";
          }
        },
      ],
      async requestHandler({ page, response }) {
        captured = await navigateAndCapturePlaywright(page, req, {
          skipGoto: true,
          initialResponse: response,
          tracker,
          deadlineMs,
        });
      },
      async failedRequestHandler({ page, response }, error) {
        // If Crawlee aborted after a real HTTP response (e.g. 403/429/503 or load timeout
        // on a page whose DOM already loaded), capture the response cleanly instead of throwing.
        const activePage = page || trackedPage;
        if (activePage && tracker && tracker.status > 0) {
          try {
            captured = await navigateAndCapturePlaywright(activePage, req, {
              skipGoto: true,
              initialResponse: response,
              tracker,
              deadlineMs,
            });
            return;
          } catch {
            // Fall through to report the underlying error.
          }
        }
        capturedErr = error;
      },
    },
    config,
  );

  try {
    await crawler.run([req.url]);
  } finally {
    await crawler.teardown().catch(() => {});
  }

  if (captured) {
    return captured;
  }
  if (capturedErr) {
    throw capturedErr;
  }
  throw new Error("crawlee-js completed without capturing a response");
}

serveAdapter({
  adapterSlug: "crawlee-js",
  scrapeFn: scrape,
  supportsScreenshots: true,
  toolVersion: resolvePackageVersion("crawlee"),
});
