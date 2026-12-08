/**
 * Lightpanda headless CDP browser adapter (supports_screenshots = false).
 */

import { spawn } from "node:child_process";
import net from "node:net";
import puppeteer from "puppeteer-core";
import {
  filterHeadersSubset,
  resolveCommandVersion,
  serveAdapter,
} from "./_shared/node_runtime.mjs";

const LIGHTPANDA_BIN = process.env.LIGHTPANDA_BIN || "/usr/local/bin/lightpanda";

function pickFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForPort(port, deadlineMs) {
  while (Date.now() < deadlineMs) {
    const ok = await new Promise((resolve) => {
      const sock = net.connect({ host: "127.0.0.1", port });
      sock.once("connect", () => {
        sock.destroy();
        resolve(true);
      });
      sock.once("error", () => {
        sock.destroy();
        resolve(false);
      });
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 75));
  }
  throw new Error("timed out waiting for lightpanda CDP port");
}

function withTimeout(promise, ms, message) {
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(message);
      err.name = "TimeoutError";
      reject(err);
    }, ms);
    timer.unref?.();
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

async function scrape(req) {
  const port = await pickFreePort();
  const env = { ...process.env };
  if (req.proxy_url) {
    env.HTTP_PROXY = req.proxy_url;
    env.HTTPS_PROXY = req.proxy_url;
    env.http_proxy = req.proxy_url;
    env.https_proxy = req.proxy_url;
  }

  const child = spawn(
    LIGHTPANDA_BIN,
    ["serve", "--host", "127.0.0.1", "--port", String(port)],
    {
      env,
      stdio: ["ignore", "ignore", "ignore"],
    },
  );

  const timeoutMs = Math.max(5000, Number(req.timeout_ms) || 30000);
  const hardDeadlineMs = timeoutMs + 2000;
  let browser = null;
  try {
    return await withTimeout(
      (async () => {
        await waitForPort(port, Date.now() + Math.min(8000, timeoutMs));
        browser = await puppeteer.connect({
          browserWSEndpoint: `ws://127.0.0.1:${port}`,
          protocolTimeout: timeoutMs,
        });

        const context = await browser.createBrowserContext();
        const page = await context.newPage();

        const response = await page.goto(req.url, {
          waitUntil: "domcontentloaded",
          timeout: timeoutMs,
        });

        const html = await page.content();
        const title = await page.title().catch(() => "");
        const headersSubset = filterHeadersSubset(response?.headers(), req.proxy_url);

        return {
          http_status: response ? response.status() : 0,
          final_url: page.url() || req.url,
          title,
          content_type: headersSubset["content-type"] || (html ? "text/html; charset=utf-8" : ""),
          body_bytes: Buffer.byteLength(html, "utf8"),
          headers_subset: headersSubset,
          html,
        };
      })(),
      hardDeadlineMs,
      `lightpanda scrape exceeded timeout_ms=${timeoutMs}`,
    );
  } finally {
    if (browser) {
      await withTimeout(
        browser.disconnect().catch(() => {}),
        1500,
        "lightpanda disconnect timeout",
      ).catch(() => {});
    }
    if (child.exitCode === null && !child.killed) {
      child.kill("SIGTERM");
      await new Promise((resolve) => {
        const t = setTimeout(() => {
          if (child.exitCode === null) child.kill("SIGKILL");
          resolve();
        }, 2000);
        child.once("exit", () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
  }
}

serveAdapter({
  adapterSlug: "lightpanda",
  scrapeFn: scrape,
  supportsScreenshots: false,
  toolVersion: resolveCommandVersion(LIGHTPANDA_BIN, ["version"], {
    fallback: process.env.LIGHTPANDA_VERSION || "",
  }),
});
