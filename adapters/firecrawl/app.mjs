/**
 * Self-hosted Firecrawl bridge adapter calling FIRECRAWL_API_URL /v1/scrape.
 *
 * Uses memory_scope = "stack_cgroup" because scraping executes across the
 * adapter and self-hosted Firecrawl sidecar containers.
 */

import {
  filterHeadersSubset,
  serveAdapter,
} from "./_shared/node_runtime.mjs";

const FIRECRAWL_API_URL = (process.env.FIRECRAWL_API_URL || "http://firecrawl-api:3002").replace(/\/+$/, "");

function parseSidecarCgroupPaths() {
  const raw = (process.env.FIRECRAWL_SIDECAR_CGROUP_PATHS || "").trim();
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

async function callFirecrawl(endpoint, body, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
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

async function scrape(req) {
  const endpoint = `${FIRECRAWL_API_URL}/v1/scrape`;
  const baseBody = {
    url: req.url,
    formats: req.capture_screenshot ? ["html", "screenshot"] : ["html"],
    timeout: req.timeout_ms,
  };

  let res = await callFirecrawl(endpoint, baseBody, req.timeout_ms + 2000);

  // Self-hosted Firecrawl deployments may reject screenshot format; retry cleanly without it.
  if (req.capture_screenshot && (!res.ok || !res.json?.success)) {
    res = await callFirecrawl(
      endpoint,
      { url: req.url, formats: ["html"], timeout: req.timeout_ms },
      req.timeout_ms + 2000,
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
  const statusCode = Number(meta.statusCode || (html ? 200 : 0));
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
}

serveAdapter({
  adapterSlug: "firecrawl",
  scrapeFn: scrape,
  supportsScreenshots: true,
  cgroupScope: "stack_cgroup",
  extraCgroupPaths: parseSidecarCgroupPaths(),
});
