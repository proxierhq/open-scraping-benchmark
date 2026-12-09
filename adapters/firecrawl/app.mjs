/**
 * Self-hosted Firecrawl bridge adapter calling FIRECRAWL_API_URL /v1/scrape.
 *
 * Memory scope:
 *   Requests "stack_cgroup" and passes SIDECAR_CGROUP_PATHS into the shared
 *   runtime, which ONLY reports "stack_cgroup" when EVERY configured sidecar
 *   cgroup file is readable (otherwise downgrading cleanly to "container_cgroup"
 *   or "process_fallback").
 *
 * Proxy enforcement (per-attempt egress gateway + network air-gap + fail-closed):
 *   Self-hosted Firecrawl v2.8.0 configures proxies statically via PROXY_SERVER
 *   on both `firecrawl-api` (undici ProxyAgent) and `firecrawl-playwright`.
 *   In Compose, all Firecrawl sidecars attach strictly to an `internal: true`
 *   Docker network (`proxier-firecrawl-internal`) with zero direct internet
 *   route, so 100% of outbound traffic must traverse `adapter-firecrawl:8091`.
 *
 *   Fail-closed guarantees:
 *     1. Without either an active embedded proxy gateway OR an explicit
 *        external `FIRECRAWL_PROXY_ENFORCED_GATEWAY_URL`, any request with
 *        `req.proxy_url` fails closed with `error_kind = "proxy_error"` and
 *        zero calls to `FIRECRAWL_API_URL`.
 *     2. When idle (between attempts), the embedded gateway rejects all
 *        outbound traffic with HTTP 403.
 *     3. After a proxied scrape completes via the embedded gateway, if zero
 *        upstream-accepted requests traversed the gateway (e.g., cache hit,
 *        misconfigured sidecar, or upstream-denied 403 only), the adapter
 *        fails closed with `error_kind = "proxy_error"`.
 *     4. If a scrape aborts or errors before confirmed sidecar cleanup, the
 *        adapter closes the session (destroying all active sockets) and drains
 *        any late sidecar connections against the closed 403 gateway before
 *        releasing the concurrency-1 mutex for the next attempt.
 */

import { pathToFileURL } from "node:url";
import {
  filterHeadersSubset,
  scrubProxyCredentials,
  serveAdapter,
} from "../_shared/node_runtime.mjs";
import { createFirecrawlProxyGateway } from "./proxy_gateway.mjs";

export function parseSidecarCgroupPaths(env = process.env) {
  const raw = (env.SIDECAR_CGROUP_PATHS || env.FIRECRAWL_SIDECAR_CGROUP_PATHS || "").trim();
  if (!raw) {
    return [];
  }
  return raw.split(",").map((p) => p.trim()).filter(Boolean);
}

function decodeScreenshotField(value) {
  if (typeof value !== "string" || !value.trim()) {
    return null;
  }
  const trimmed = value.trim();
  if (/^https?:\/\//i.test(trimmed)) {
    // External screenshot URLs are skipped so we never issue unvalidated egress.
    return null;
  }
  const dataUriMatch = trimmed.match(/^data:image\/[a-z0-9.+-]+;base64,(.+)$/i);
  const b64 = dataUriMatch ? dataUriMatch[1] : trimmed;
  try {
    const buf = Buffer.from(b64, "base64");
    return buf.length > 0 ? buf : null;
  } catch {
    return null;
  }
}

async function callFirecrawl(endpoint, body, headers, timeoutMs, fetchImpl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchImpl(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    const text = await resp.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: resp.status, ok: resp.ok, json, rawText: text };
  } finally {
    clearTimeout(timer);
  }
}

export function createFirecrawlScrapeFn({
  apiUrl = process.env.FIRECRAWL_API_URL || "http://firecrawl-api:3002",
  playwrightCleanupUrl = process.env.FIRECRAWL_PLAYWRIGHT_URL || "",
  proxyEnforcedGatewayUrl = process.env.FIRECRAWL_PROXY_ENFORCED_GATEWAY_URL || "",
  proxyGateway = null,
  fetchImpl = fetch,
  cleanupBarrierTimeoutMs = 5000,
  postCompleteQuietMs = 50,
  abortDrainQuietMs = 150,
  abortDrainMaxWaitMs = 1000,
} = {}) {
  const normalizedApiUrl = String(apiUrl).replace(/\/+$/, "");
  const normalizedPlaywrightUrl = String(playwrightCleanupUrl || "").trim();
  const normalizedGatewayUrl = String(proxyEnforcedGatewayUrl || "").trim().replace(/\/+$/, "");
  // Tracks whether the prior proxied attempt has confirmed Playwright cleanup via
  // the single-permit semaphore barrier before another proxy session may open.
  let priorCleanupPending = false;

  async function runPlaywrightCleanupBarrier() {
    if (!normalizedPlaywrightUrl) {
      return true;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), cleanupBarrierTimeoutMs);
    try {
      // With MAX_CONCURRENT_PAGES=1 on firecrawl-playwright, POST /scrape with a
      // syntactically valid RFC 2606 .invalid URL blocks at pageSemaphore.acquire()
      // until the previous attempt's `finally { page.close(); context.close(); }`
      // has completely finished, then hits our closed (403) gateway immediately with
      // zero upstream egress and releases the semaphore.
      const resp = await fetchImpl(normalizedPlaywrightUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          url: "http://barrier.invalid/",
          timeout: Math.min(1000, cleanupBarrierTimeoutMs),
        }),
        signal: controller.signal,
      });
      // Require a complete, recognized Playwright /scrape JSON response (200 with
      // content/pageStatusCode or 500 with JSON error string); reject 400, 404,
      // 502/503/504, non-JSON, or truncated/stalled bodies so the gateway never
      // reopens after a failed or misrouted barrier probe.
      if (resp.status !== 200 && resp.status !== 500) {
        controller.abort();
        try {
          await resp.body?.cancel?.();
        } catch {
          // ignore body cancel error on rejected status
        }
        return false;
      }
      const bodyText = await resp.text();
      let parsed = null;
      try {
        parsed = JSON.parse(bodyText);
      } catch {
        return false;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return false;
      }
      if (resp.status === 200) {
        return "content" in parsed || "pageStatusCode" in parsed;
      }
      return typeof parsed.error === "string" && parsed.error.length > 0;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  return async function scrape(req) {
    const requestedProxy = String(req.proxy_url || "").trim();
    const requestHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };

    let targetBaseUrl = normalizedApiUrl;
    let gatewaySession = null;

    if (requestedProxy) {
      if (normalizedGatewayUrl) {
        targetBaseUrl = normalizedGatewayUrl;
        requestHeaders["X-Proxier-Upstream-Proxy"] = requestedProxy;
      } else if (proxyGateway && proxyGateway.isRunning()) {
        if (priorCleanupPending) {
          const cleared = await runPlaywrightCleanupBarrier();
          if (!cleared) {
            return {
              http_status: 0,
              final_url: req.url,
              error_kind: "proxy_error",
              error_message:
                "refusing to open next firecrawl proxy session until prior playwright context cleanup is confirmed",
            };
          }
          priorCleanupPending = false;
        }
        try {
          gatewaySession = proxyGateway.beginSession(requestedProxy);
        } catch (err) {
          return {
            http_status: 0,
            final_url: req.url,
            error_kind: "proxy_error",
            error_message: scrubProxyCredentials(
              err instanceof Error ? err.message : String(err),
              requestedProxy,
            ),
          };
        }
        targetBaseUrl = normalizedApiUrl;
      } else {
        return {
          http_status: 0,
          final_url: req.url,
          error_kind: "proxy_error",
          error_message:
            "self-hosted firecrawl cannot guarantee per-request proxy_url routing across all engines without an active proxy gateway or FIRECRAWL_PROXY_ENFORCED_GATEWAY_URL",
        };
      }
    }

    let cleanSidecarCompletion = false;
    try {
      const endpoint = `${targetBaseUrl}/v2/scrape`;
      // Give Firecrawl slightly less time than our HTTP client abort timeout so
      // Firecrawl's playwright sidecar finishes closing its BrowserContext cleanly
      // before our HTTP request aborts.
      const sidecarTimeoutMs = req.timeout_ms > 3000 ? req.timeout_ms - 1500 : req.timeout_ms;
      const clientAbortMs = req.timeout_ms + 2500;

      const baseBody = {
        url: req.url,
        formats: req.capture_screenshot ? ["html", "screenshot"] : ["html"],
        timeout: sidecarTimeoutMs,
      };

      const startedAt = Date.now();
      let res = await callFirecrawl(
        endpoint,
        baseBody,
        requestHeaders,
        clientAbortMs,
        fetchImpl,
      );

      // Retry without screenshot only when self-hosted Firecrawl rejected the
      // screenshot format before issuing any upstream request (either 400/422/
      // "screenshot", or HTTP 500 SCRAPE_ALL_ENGINES_FAILED with "Engines tried: []"),
      // and only while positive scrape budget remains. Never retry on target HTTP
      // blocks, timeouts, or once any proxied request has been forwarded (or when
      // an external proxy gateway cannot verify zero forwarded egress).
      const initialErrText = String(res.json?.error || "").toLowerCase();
      const initialMetaStatus = Number(res.json?.data?.metadata?.statusCode || 0);
      const isTimeoutErr = initialErrText.includes("timed out") || initialErrText.includes("timeout");
      const hasVerifiedZeroEgress =
        !requestedProxy ||
        (gatewaySession !== null &&
          typeof gatewaySession.getObservedRequests === "function" &&
          gatewaySession.getObservedRequests() === 0 &&
          gatewaySession.getForwardedRequests() === 0);
      const noEnginesTried =
        res.status === 500 &&
        res.json?.code === "SCRAPE_ALL_ENGINES_FAILED" &&
        initialErrText.includes("engines tried: []");
      const elapsedMs = Date.now() - startedAt;
      const retrySidecarTimeoutMs = sidecarTimeoutMs - elapsedMs;
      const retryClientAbortMs = clientAbortMs - elapsedMs;
      if (
        req.capture_screenshot &&
        (!res.ok || !res.json?.success) &&
        !isTimeoutErr &&
        initialMetaStatus === 0 &&
        hasVerifiedZeroEgress &&
        retrySidecarTimeoutMs > 0 &&
        retryClientAbortMs > 0 &&
        (initialErrText.includes("screenshot") ||
          noEnginesTried ||
          res.status === 400 ||
          res.status === 422)
      ) {
        res = await callFirecrawl(
          endpoint,
          { url: req.url, formats: ["html"], timeout: retrySidecarTimeoutMs },
          requestHeaders,
          retryClientAbortMs,
          fetchImpl,
        );
      }

      if (!res.ok || !res.json?.success) {
        const errData = res.json?.data || {};
        const errMeta = errData.metadata || {};
        const errHtml = typeof errData.html === "string"
          ? errData.html
          : typeof errData.rawHtml === "string"
            ? errData.rawHtml
            : "";
        const errStatusCode = Number(errMeta.statusCode || 0);
        // If Firecrawl captured an actual HTTP response (e.g. 403/429/503 WAF page),
        // verify enforced proxy egress before returning it for verdict classification.
        if (errStatusCode > 0 && errHtml) {
          cleanSidecarCompletion = true;
          if (gatewaySession && gatewaySession.getForwardedRequests() === 0) {
            return {
              http_status: 0,
              final_url: req.url,
              error_kind: "proxy_error",
              error_message:
                "firecrawl returned error response without upstream-accepted egress through enforced per-attempt proxy gateway",
            };
          }
          const errContentType = String(
            errMeta["content-type"] || errMeta.contentType || "text/html; charset=utf-8",
          );
          const errHeaders = filterHeadersSubset(
            { "content-type": errContentType, ...(errMeta.headers || {}) },
            req.proxy_url,
          );
          return {
            http_status: errStatusCode,
            final_url: String(errMeta.sourceURL || errMeta.url || req.url),
            title: String(errMeta.title || ""),
            content_type: errContentType,
            body_bytes: Buffer.byteLength(errHtml, "utf8"),
            headers_subset: errHeaders,
            html: errHtml,
          };
        }

        const errDetail = String(res.json?.error || `firecrawl sidecar returned HTTP ${res.status}`);
        const lowerErr = errDetail.toLowerCase();
        const errKind =
          lowerErr.includes("timed out") || lowerErr.includes("timeout")
            ? "timeout"
            : "scrape_error";
        return {
          http_status: errStatusCode,
          final_url: req.url,
          error_kind: errKind,
          error_message: scrubProxyCredentials(errDetail, requestedProxy),
        };
      }

      cleanSidecarCompletion = true;

      // Fail closed if Firecrawl returned a successful scrape for a proxied attempt
      // without at least one upstream-accepted request traversing the proxy gateway.
      if (gatewaySession && gatewaySession.getForwardedRequests() === 0) {
        return {
          http_status: 0,
          final_url: req.url,
          error_kind: "proxy_error",
          error_message:
            "firecrawl completed scrape without upstream-accepted egress through enforced per-attempt proxy gateway",
        };
      }

      const data = res.json.data || {};
      const meta = data.metadata || {};
      const html = typeof data.html === "string"
        ? data.html
        : typeof data.rawHtml === "string"
          ? data.rawHtml
          : "";
      const statusCode = Number(meta.statusCode || 0);
      const contentType = String(meta["content-type"] || meta.contentType || (html ? "text/html; charset=utf-8" : ""));
      const headersSubset = filterHeadersSubset(
        { "content-type": contentType, ...(meta.headers || {}) },
        req.proxy_url,
      );
      const screenshotBytes = req.capture_screenshot ? decodeScreenshotField(data.screenshot) : null;

      return {
        http_status: statusCode,
        final_url: String(meta.sourceURL || meta.url || req.url),
        title: String(meta.title || ""),
        content_type: contentType,
        body_bytes: Buffer.byteLength(html, "utf8"),
        visible_text_sample: html ? "" : String(data.markdown || ""),
        headers_subset: headersSubset,
        html,
        screenshot_bytes: screenshotBytes,
      };
    } finally {
      if (gatewaySession) {
        gatewaySession.end();
        if (normalizedPlaywrightUrl) {
          const barrierConfirmed = await runPlaywrightCleanupBarrier();
          priorCleanupPending = !barrierConfirmed;
        }
        if (proxyGateway && typeof proxyGateway.waitForQuiet === "function") {
          const quietMs = cleanSidecarCompletion ? postCompleteQuietMs : abortDrainQuietMs;
          if (quietMs > 0) {
            await proxyGateway.waitForQuiet({
              quietMs,
              maxWaitMs: cleanSidecarCompletion
                ? Math.max(quietMs * 4, abortDrainMaxWaitMs)
                : abortDrainMaxWaitMs,
            });
          }
        }
      }
    }
  };
}

export function createFirecrawlVersionResolver({
  apiUrl = process.env.FIRECRAWL_API_URL || "http://firecrawl-api:3002",
  fallbackVersion = process.env.FIRECRAWL_VERSION || "",
  fetchImpl = globalThis.fetch,
  timeoutMs = 1500,
} = {}) {
  const normalizedApiUrl = String(apiUrl || "").trim().replace(/\/+$/, "");
  const fallback = String(fallbackVersion || "").trim();

  return async function resolveFirecrawlVersion() {
    if (!normalizedApiUrl) {
      return "";
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetchImpl(`${normalizedApiUrl}/`, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (!resp.ok) {
        controller.abort();
        try {
          await resp.body?.cancel?.();
        } catch {
          // ignore body cancel errors on unhealthy probe
        }
        return "";
      }
      const headerVer = String(
        resp.headers?.get?.("x-firecrawl-version") ||
          resp.headers?.get?.("X-Firecrawl-Version") ||
          "",
      ).trim();
      let bodyVer = "";
      try {
        const text = await resp.text();
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === "object" && typeof parsed.version === "string") {
          bodyVer = parsed.version.trim();
        }
      } catch {
        // non-JSON root response is fine; fall back to runtime Compose env
      }
      if (headerVer) {
        return headerVer;
      }
      // Upstream Firecrawl's apps/api/package.json hardcodes "1.0.0"; treat any
      // explicit non-placeholder version from the running API as authoritative.
      if (bodyVer && bodyVer !== "1.0.0") {
        return bodyVer;
      }
      return fallback;
    } catch {
      return "";
    } finally {
      clearTimeout(timer);
    }
  };
}

async function main() {
  const gatewayBindAddr = (process.env.FIRECRAWL_PROXY_GATEWAY_BIND_ADDR || "").trim();
  const externalGatewayUrl = (process.env.FIRECRAWL_PROXY_ENFORCED_GATEWAY_URL || "").trim();
  const gatewayToken = (process.env.FIRECRAWL_PROXY_GATEWAY_TOKEN || "").trim();
  const allowedUpstreamHosts = (process.env.FIRECRAWL_ALLOWED_UPSTREAM_HOSTS || "").trim();

  let proxyGateway = null;
  if (gatewayBindAddr && !externalGatewayUrl) {
    proxyGateway = createFirecrawlProxyGateway({
      bindAddr: gatewayBindAddr,
      authToken: gatewayToken,
      allowedUpstreamHosts,
    });
    const bound = await proxyGateway.start();
    process.stderr.write(
      `[firecrawl] per-attempt proxy gateway listening on ${bound.host}:${bound.port}\n`,
    );
    const closeGateway = () => {
      proxyGateway.close().catch(() => {});
    };
    process.once("SIGTERM", closeGateway);
    process.once("SIGINT", closeGateway);
  }

  serveAdapter({
    adapterSlug: "firecrawl",
    scrapeFn: createFirecrawlScrapeFn({ proxyGateway }),
    supportsScreenshots: false,
    cgroupScope: "stack_cgroup",
    extraCgroupPaths: parseSidecarCgroupPaths(),
    toolVersion: createFirecrawlVersionResolver(),
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`[firecrawl] fatal startup error: ${err?.message || err}\n`);
    process.exit(1);
  });
}
