/**
 * Self-hosted Firecrawl bridge adapter calling FIRECRAWL_API_URL /v1/scrape.
 *
 * Memory scope:
 *   Requests "stack_cgroup" and passes SIDECAR_CGROUP_PATHS into the shared
 *   runtime, which ONLY reports "stack_cgroup" when EVERY configured sidecar
 *   cgroup file is readable (otherwise downgrading cleanly to "container_cgroup"
 *   or "process_fallback").
 *
 * Proxy enforcement (fail-closed):
 *   Self-hosted Firecrawl OSS configures proxies globally via PROXY_SERVER on its
 *   playwright sidecar and does not natively accept arbitrary per-request proxy
 *   credentials on /v1/scrape. When req.proxy_url is supplied, this adapter NEVER
 *   silently falls back to direct egress: it succeeds only when the requested
 *   proxy matches FIRECRAWL_CONFIGURED_PROXY_URL or when a dynamic proxy gateway
 *   is explicitly wired via FIRECRAWL_PROXY_ROUTER_URL; otherwise it fails closed
 *   with error_kind = "proxy_error".
 */

import { pathToFileURL } from "node:url";
import {
  filterHeadersSubset,
  serveAdapter,
} from "../_shared/node_runtime.mjs";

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
  configuredProxyUrl = process.env.FIRECRAWL_CONFIGURED_PROXY_URL || "",
  proxyRouterUrl = process.env.FIRECRAWL_PROXY_ROUTER_URL || "",
  fetchImpl = fetch,
} = {}) {
  const normalizedApiUrl = String(apiUrl).replace(/\/+$/, "");
  const normalizedConfiguredProxy = String(configuredProxyUrl || "").trim();
  const normalizedRouterUrl = String(proxyRouterUrl || "").trim();

  return async function scrape(req) {
    const requestedProxy = String(req.proxy_url || "").trim();
    const requestHeaders = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };

    if (requestedProxy) {
      if (normalizedRouterUrl) {
        // Explicit dynamic proxy gateway configured to route sidecar egress per request.
        requestHeaders["X-Proxier-Upstream-Proxy"] = requestedProxy;
      } else if (!normalizedConfiguredProxy || requestedProxy !== normalizedConfiguredProxy) {
        // Fail closed: never silently ignore proxy_url and fall back to direct egress.
        return {
          http_status: 0,
          final_url: req.url,
          error_kind: "proxy_error",
          error_message:
            "self-hosted firecrawl cannot honor requested proxy_url without matching FIRECRAWL_CONFIGURED_PROXY_URL or FIRECRAWL_PROXY_ROUTER_URL",
        };
      }
    }

    const endpoint = `${normalizedApiUrl}/v1/scrape`;
    const baseBody = {
      url: req.url,
      formats: req.capture_screenshot ? ["html", "screenshot"] : ["html"],
      timeout: req.timeout_ms,
    };

    let res = await callFirecrawl(
      endpoint,
      baseBody,
      requestHeaders,
      req.timeout_ms + 2000,
      fetchImpl,
    );

    // Self-hosted Firecrawl deployments may reject screenshot format; retry cleanly without it.
    if (req.capture_screenshot && (!res.ok || !res.json?.success)) {
      res = await callFirecrawl(
        endpoint,
        { url: req.url, formats: ["html"], timeout: req.timeout_ms },
        requestHeaders,
        req.timeout_ms + 2000,
        fetchImpl,
      );
    }

    if (!res.ok || !res.json?.success) {
      const errDetail = res.json?.error || `firecrawl sidecar returned HTTP ${res.status}`;
      return {
        http_status: Number(res.json?.data?.metadata?.statusCode || 0),
        final_url: req.url,
        error_kind: "scrape_error",
        error_message: String(errDetail),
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
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  serveAdapter({
    adapterSlug: "firecrawl",
    scrapeFn: createFirecrawlScrapeFn(),
    supportsScreenshots: true,
    cgroupScope: "stack_cgroup",
    extraCgroupPaths: parseSidecarCgroupPaths(),
  });
}
