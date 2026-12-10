/**
 * Lightpanda headless CDP browser adapter (supports_screenshots = false).
 */

import { spawn } from "node:child_process";
import net from "node:net";
import { pathToFileURL } from "node:url";
import {
  CHALLENGE_SETTLE_MAX_MS,
  DEFAULT_VISIBLE_TEXT_CHARS,
  attachMainFrameResponseTracker,
  countCodePointsAndSlice,
  extractHtmlMetadata,
  filterHeadersSubset,
  isTimeoutError,
  looksLikeChallenge,
  readRenderedSnapshot,
  resolveCommandVersion,
  safePageContent,
  serveAdapter,
} from "../_shared/node_runtime.mjs";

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

function withTimeout(promise, ms, message, onTimeout) {
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      if (typeof onTimeout === "function") {
        try {
          onTimeout();
        } catch {
          // ignore callback errors
        }
      }
      const err = new Error(message);
      err.name = "TimeoutError";
      reject(err);
    }, ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

export function resolveTimeoutMs(rawTimeoutMs, defaultMs = 60000) {
  const num = Number(rawTimeoutMs);
  if (Number.isFinite(num) && num > 0) {
    return Math.floor(num);
  }
  return defaultMs;
}

async function defaultConnect(opts) {
  const { default: puppeteer } = await import("puppeteer-core");
  return puppeteer.connect(opts);
}

export function createLightpandaScrapeFn({
  binPath = LIGHTPANDA_BIN,
  spawnImpl = spawn,
  pickFreePortImpl = pickFreePort,
  waitForPortImpl = waitForPort,
  connectImpl = defaultConnect,
  deadlineGraceMs = 2000,
} = {}) {
  return async function scrape(req) {
    const port = await pickFreePortImpl();
    const env = { ...process.env };
    if (req.proxy_url) {
      env.HTTP_PROXY = req.proxy_url;
      env.HTTPS_PROXY = req.proxy_url;
      env.http_proxy = req.proxy_url;
      env.https_proxy = req.proxy_url;
    }

    const child = spawnImpl(
      binPath,
      ["serve", "--host", "127.0.0.1", "--port", String(port)],
      {
        env,
        stdio: ["ignore", "ignore", "ignore"],
      },
    );

    const timeoutMs = resolveTimeoutMs(req.timeout_ms, 60000);
    const deadline = Date.now() + timeoutMs;
    const hardDeadlineMs = timeoutMs + Math.max(0, Number(deadlineGraceMs) || 0);
    let browser = null;
    let timedOut = false;

    const terminateChild = () => {
      if (child && child.exitCode === null && !child.killed) {
        try {
          child.kill("SIGTERM");
        } catch {
          // ignore kill error
        }
      }
    };

    const runWork = async () => {
      await waitForPortImpl(port, Date.now() + Math.min(8000, timeoutMs));
      if (timedOut) {
        throw new Error(`lightpanda scrape exceeded timeout_ms=${timeoutMs}`);
      }

      const connected = await connectImpl({
        browserWSEndpoint: `ws://127.0.0.1:${port}`,
        protocolTimeout: timeoutMs,
      });

      if (timedOut) {
        await connected?.disconnect?.().catch(() => {});
        throw new Error(`lightpanda scrape exceeded timeout_ms=${timeoutMs}`);
      }
      browser = connected;

      const context = await browser.createBrowserContext();
      if (timedOut) {
        throw new Error(`lightpanda scrape exceeded timeout_ms=${timeoutMs}`);
      }
      const page = await context.newPage();
      if (timedOut) {
        throw new Error(`lightpanda scrape exceeded timeout_ms=${timeoutMs}`);
      }

      const tracker = attachMainFrameResponseTracker(page);
      let response = null;
      const gotoBudget = deadline - Date.now();
      if (gotoBudget <= 0) {
        throw new Error(`lightpanda scrape exceeded timeout_ms=${timeoutMs}`);
      }
      try {
        response = await page.goto(req.url, {
          waitUntil: "load",
          timeout: gotoBudget,
        });
      } catch (err) {
        if (!isTimeoutError(err) || timedOut) {
          throw err;
        }
        const partial = await safePageContent(page, 2).catch(() => "");
        if (tracker.status <= 0 && partial.length < 200) {
          throw err;
        }
      }
      if (timedOut) {
        throw new Error(`lightpanda scrape exceeded timeout_ms=${timeoutMs}`);
      }

      const readMeta = () => {
        const status = tracker.status || (response ? response.status() : 0);
        const headers = Object.keys(tracker.headers).length > 0
          ? { ...tracker.headers }
          : { ...(response?.headers?.() || {}) };
        return { status, headers, url: tracker.url || "" };
      };

      const readLightpandaSnapshot = async (retries = 3) => {
        const seqBefore = Number(tracker.navSeq || 0);
        const metaBefore = readMeta();
        let snap = await readRenderedSnapshot(page, deadline, { retries });
        let meta = metaBefore;
        if (Number(tracker.navSeq || 0) !== seqBefore && deadline - Date.now() > 150) {
          try {
            snap = await readRenderedSnapshot(page, deadline, { retries: 1 });
            meta = readMeta();
          } catch {
            // Keep pre-drift snapshot paired with pre-drift metadata.
          }
        }
        return {
          ...snap,
          httpStatus: meta.status,
          rawHeaders: meta.headers,
          trackerUrl: meta.url,
          navSeq: Number(tracker.navSeq || 0),
        };
      };

      let snapshot = await readLightpandaSnapshot(3);

      // Bounded challenge-settle loop within remaining timeout budget.
      const reserveMs = Math.min(1500, Math.floor(timeoutMs * 0.15));
      const settleDeadline = Math.min(deadline - reserveMs, Date.now() + CHALLENGE_SETTLE_MAX_MS);
      while (
        !timedOut &&
        Date.now() < settleDeadline &&
        looksLikeChallenge(
          snapshot.httpStatus,
          snapshot.rawHeaders,
          snapshot.title,
          snapshot.html,
          snapshot.hasInnerText ? snapshot.innerText : null,
        )
      ) {
        const stepMs = Math.min(1000, settleDeadline - Date.now());
        if (stepMs <= 0) break;
        await new Promise((r) => setTimeout(r, stepMs));
        if (timedOut) break;
        try {
          snapshot = await readLightpandaSnapshot(2);
        } catch {
          // Keep last valid snapshot if page is mid-transition or deadline is tight.
        }
      }

      const html = snapshot.html || "";
      const headersSubset = filterHeadersSubset(snapshot.rawHeaders, req.proxy_url);
      let finalUrl = snapshot.url || "";
      if (!finalUrl || finalUrl === "about:blank") {
        finalUrl = snapshot.trackerUrl || req.url;
      }

      // Preserve authoritative rendered innerText (including empty string "") whenever
      // JS evaluation succeeded; only fall back to HTML stripping when unavailable.
      const renderedTextAvailable = Boolean(snapshot.hasInnerText);
      const fallbackMeta = renderedTextAvailable
        ? null
        : extractHtmlMetadata(html, DEFAULT_VISIBLE_TEXT_CHARS);
      const visibleTextSample = renderedTextAvailable
        ? String(snapshot.innerText || "")
        : fallbackMeta.visibleTextSample;
      const visibleTextChars = renderedTextAvailable
        ? Math.max(
            countCodePointsAndSlice(visibleTextSample, 0).codePoints,
            Number(snapshot.innerTextLen || 0) || 0,
          )
        : Number(fallbackMeta.visibleTextChars || countCodePointsAndSlice(visibleTextSample, 0).codePoints);

      return {
        http_status: snapshot.httpStatus,
        final_url: finalUrl,
        title: snapshot.title || "",
        content_type: headersSubset["content-type"] || (html ? "text/html; charset=utf-8" : ""),
        body_bytes: Buffer.byteLength(html, "utf8"),
        visible_text_sample: visibleTextSample,
        visible_text_chars: visibleTextChars,
        visible_text_is_rendered: renderedTextAvailable,
        headers_subset: headersSubset,
        html,
      };
    };

    try {
      const workPromise = runWork();
      // Suppress unhandled rejections if workPromise settles after timeout fires.
      workPromise.catch(() => {});
      return await withTimeout(
        workPromise,
        hardDeadlineMs,
        `lightpanda scrape exceeded timeout_ms=${timeoutMs}`,
        () => {
          timedOut = true;
          terminateChild();
        },
      );
    } finally {
      timedOut = true;
      if (browser) {
        await withTimeout(
          browser.disconnect().catch(() => {}),
          1500,
          "lightpanda disconnect timeout",
        ).catch(() => {});
      }
      if (child && child.exitCode === null) {
        terminateChild();
        await new Promise((resolve) => {
          const t = setTimeout(() => {
            if (child.exitCode === null) {
              try {
                child.kill("SIGKILL");
              } catch {
                // ignore
              }
            }
            resolve();
          }, 2000);
          t.unref?.();
          child.once("exit", () => {
            clearTimeout(t);
            resolve();
          });
        });
      }
    }
  };
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  serveAdapter({
    adapterSlug: "lightpanda",
    scrapeFn: createLightpandaScrapeFn(),
    supportsScreenshots: false,
    toolVersion: resolveCommandVersion(LIGHTPANDA_BIN, ["version"], {
      fallback: process.env.LIGHTPANDA_VERSION || "",
    }),
  });
}
