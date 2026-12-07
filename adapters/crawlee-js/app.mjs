/**
 * Crawlee (JS) adapter (PlaywrightCrawler headless default).
 */

import { Configuration, PlaywrightCrawler, ProxyConfiguration } from "crawlee";
import {
  filterHeadersSubset,
  resolvePackageVersion,
  serveAdapter,
} from "./_shared/node_runtime.mjs";

async function scrape(req) {
  const timeoutSecs = Math.max(5, Math.ceil(req.timeout_ms / 1000));
  const config = new Configuration({ persistStorage: false });

  let captured = null;
  let capturedErr = null;

  const proxyConfiguration = req.proxy_url
    ? new ProxyConfiguration({ proxyUrls: [req.proxy_url] })
    : undefined;

  const crawler = new PlaywrightCrawler(
    {
      headless: true,
      maxConcurrency: 1,
      maxRequestRetries: 0,
      navigationTimeoutSecs: timeoutSecs,
      requestHandlerTimeoutSecs: timeoutSecs + 5,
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
        async ({ page }) => {
          await page.setViewportSize({ width: 1280, height: 720 });
        },
      ],
      async requestHandler({ page, response }) {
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

        captured = {
          http_status: response ? response.status() : 0,
          final_url: page.url() || req.url,
          title,
          content_type: headersSubset["content-type"] || "",
          body_bytes: Buffer.byteLength(html, "utf8"),
          headers_subset: headersSubset,
          html,
          screenshot_bytes: screenshotBytes,
        };
      },
      failedRequestHandler(_ctx, error) {
        capturedErr = error;
      },
    },
    config,
  );

  try {
    await crawler.run([{ url: req.url, uniqueKey: `${Date.now()}-${Math.random()}` }]);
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
