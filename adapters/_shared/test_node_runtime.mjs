import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";

import {
  classifyErrorKind,
  createAdapterServer,
  encodeScreenshotWebpB64,
  extractHtmlMetadata,
  filterHeadersSubset,
  normalizeToolVersion,
  parseProxyUrl,
  parseWebpDimensions,
  resolvePackageVersion,
  scrubProxyCredentials,
} from "./node_runtime.mjs";
import { createFirecrawlScrapeFn } from "../firecrawl/app.mjs";

// Valid minimal 1280x720 lossless WebP image (86 bytes).
const SAMPLE_1280X720_WEBP_B64 =
  "UklGRk4AAABXRUJQVlA4TEEAAAAv/8SzAAdQkEIUpv8BBW3bMOUPvzuO6H+G//znP//5z3/+85///Oc///nPf/7zn//85z//+c9//vOf//znP/+rAQA=";
const SAMPLE_1280X720_WEBP_BUF = Buffer.from(SAMPLE_1280X720_WEBP_B64, "base64");

// Valid minimal 1x1 WebP image (wrong dimensions; must be normalized or omitted).
const SAMPLE_1X1_WEBP_BUF = Buffer.from(
  "UklGRiQAAABXRUJQVlA4IBgAAAAwAQCdASoBAAEAAwA0JaQAA3AA/vuUAAA=",
  "base64",
);

async function startTestServer(options) {
  const server = createAdapterServer({
    adapterSlug: "test-node",
    sampleIntervalMs: 15,
    ...options,
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    server,
    baseUrl,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function postScrape(baseUrl, body) {
  const resp = await fetch(`${baseUrl}/scrape`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: resp.status, body: await resp.json() };
}

test("healthz stays responsive and scrape enforces concurrency = 1", async () => {
  let active = 0;
  let maxActive = 0;
  let resolveEntered;
  const enteredFirst = new Promise((r) => {
    resolveEntered = r;
  });

  const { baseUrl, close } = await startTestServer({
    cgroupPaths: ["/nonexistent/cgroup"],
    async scrapeFn(req) {
      active += 1;
      maxActive = Math.max(maxActive, active);
      resolveEntered();
      await delay(120);
      active -= 1;
      return {
        http_status: 200,
        final_url: req.url,
        html: "<html><head><title>Node OK</title></head><body><p>Hello</p></body></html>",
      };
    },
  });

  try {
    const p1 = postScrape(baseUrl, { url: "https://example.com/1", timeout_ms: 5000 });
    await enteredFirst;

    const healthResp = await fetch(`${baseUrl}/healthz`);
    assert.equal(healthResp.status, 200);
    assert.deepEqual(await healthResp.json(), { status: "ok", adapter: "test-node" });

    const p2 = postScrape(baseUrl, { url: "https://example.com/2", timeout_ms: 5000 });
    const [r1, r2] = await Promise.all([p1, p2]);

    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(maxActive, 1);
    assert.equal(r1.body.title, "Node OK");
    assert.equal(r2.body.title, "Node OK");
  } finally {
    await close();
  }
});

test("periodic cgroup sampler sums stack_cgroup when all sidecars are readable and downgrades when any is missing", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proxier-node-cgroup-"));
  const primaryFile = path.join(tmpDir, "memory.current");
  const sidecarFile = path.join(tmpDir, "sidecar.current");
  fs.writeFileSync(primaryFile, String(50 * 1024 * 1024));
  fs.writeFileSync(sidecarFile, String(30 * 1024 * 1024));

  // 1. All configured sidecar cgroups readable -> reports stack_cgroup with combined peak.
  const fullStackSrv = await startTestServer({
    cgroupPaths: [primaryFile],
    extraCgroupPaths: [sidecarFile],
    cgroupScope: "stack_cgroup",
    sampleIntervalMs: 15,
    async scrapeFn(req) {
      await delay(30);
      fs.writeFileSync(primaryFile, String(150 * 1024 * 1024));
      fs.writeFileSync(sidecarFile, String(100 * 1024 * 1024));
      await delay(80);
      fs.writeFileSync(primaryFile, String(60 * 1024 * 1024));
      fs.writeFileSync(sidecarFile, String(40 * 1024 * 1024));
      await delay(30);
      return { http_status: 200, final_url: req.url, html: "<p>Spiked</p>" };
    },
  });

  try {
    const { status, body } = await postScrape(fullStackSrv.baseUrl, { url: "https://example.com/" });
    assert.equal(status, 200);
    assert.equal(body.memory_scope, "stack_cgroup");
    assert.ok(body.peak_memory_mb >= 249 && body.peak_memory_mb <= 251, `got ${body.peak_memory_mb}`);
  } finally {
    await fullStackSrv.close();
  }

  // 2. Missing sidecar cgroup -> MUST downgrade cleanly to container_cgroup (never claim stack_cgroup).
  fs.writeFileSync(primaryFile, String(45 * 1024 * 1024));
  const missingSidecarSrv = await startTestServer({
    cgroupPaths: [primaryFile],
    extraCgroupPaths: [sidecarFile, path.join(tmpDir, "missing-sidecar.current")],
    cgroupScope: "stack_cgroup",
    sampleIntervalMs: 15,
    async scrapeFn(req) {
      await delay(25);
      return { http_status: 200, final_url: req.url, html: "<p>Partial</p>" };
    },
  });

  try {
    const { status, body } = await postScrape(missingSidecarSrv.baseUrl, { url: "https://example.com/" });
    assert.equal(status, 200);
    assert.equal(body.memory_scope, "container_cgroup");
    assert.equal(body.peak_memory_mb, 45);
  } finally {
    await missingSidecarSrv.close();
  }

  // 3. No sidecar paths configured -> downgrades cleanly to container_cgroup.
  const emptySidecarSrv = await startTestServer({
    cgroupPaths: [primaryFile],
    extraCgroupPaths: [],
    cgroupScope: "stack_cgroup",
    sampleIntervalMs: 15,
    async scrapeFn(req) {
      return { http_status: 200, final_url: req.url, html: "<p>Single</p>" };
    },
  });
  try {
    const { status, body } = await postScrape(emptySidecarSrv.baseUrl, { url: "https://example.com/" });
    assert.equal(status, 200);
    assert.equal(body.memory_scope, "container_cgroup");
    assert.equal(body.peak_memory_mb, 45);
  } finally {
    await emptySidecarSrv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("single-scope pinning never mixes process_fallback into cgroup peak", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proxier-node-pin-"));
  const cgroupFile = path.join(tmpDir, "memory.current");
  fs.writeFileSync(cgroupFile, String(1 * 1024 * 1024));

  const { baseUrl, close } = await startTestServer({
    cgroupPaths: [cgroupFile],
    sampleIntervalMs: 10,
    async scrapeFn(req) {
      await delay(20);
      fs.unlinkSync(cgroupFile);
      await delay(50);
      return { http_status: 200, final_url: req.url, html: "<p>Pinned</p>" };
    },
  });

  try {
    const { status, body } = await postScrape(baseUrl, { url: "https://example.com/" });
    assert.equal(status, 200);
    assert.equal(body.memory_scope, "container_cgroup");
    assert.equal(body.peak_memory_mb, 1);
  } finally {
    await close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const fallbackSrv = await startTestServer({
    cgroupPaths: ["/nonexistent/v2", "/nonexistent/v1"],
    async scrapeFn(req) {
      return { http_status: 200, final_url: req.url, html: "<p>Fallback</p>" };
    },
  });
  try {
    const { status, body } = await postScrape(fallbackSrv.baseUrl, { url: "https://example.com/" });
    assert.equal(status, 200);
    assert.equal(body.memory_scope, "process_fallback");
    assert.ok(body.peak_memory_mb > 0);
  } finally {
    await fallbackSrv.close();
  }
});

test("HTML metadata extraction strips script/style and filters headers", () => {
  const html = `
    <!doctype html>
    <html>
      <head>
        <title>  Node &amp; Benchmark   Title </title>
        <style>body { display: none; }</style>
        <script>console.log("ignore script text");</script>
      </head>
      <body>
        <noscript>No JS text</noscript>
        <h1>Main   Heading</h1>
        <p>Visible &lt;text&gt; block.</p>
        <svg><text>SVG Noise</text></svg>
      </body>
    </html>
  `;
  const { title, visibleTextSample } = extractHtmlMetadata(html);
  assert.equal(title, "Node & Benchmark Title");
  assert.ok(visibleTextSample.includes("Main Heading"));
  assert.ok(visibleTextSample.includes("Visible <text> block."));
  assert.ok(!visibleTextSample.includes("ignore script text"));
  assert.ok(!visibleTextSample.includes("display: none"));
  assert.ok(!visibleTextSample.includes("No JS text"));
  assert.ok(!visibleTextSample.includes("SVG Noise"));

  const capped = extractHtmlMetadata(`<p>${"x".repeat(6000)}</p>`).visibleTextSample;
  assert.equal(capped.length, 4000);

  const subset = filterHeadersSubset({
    "Content-Type": "text/html; charset=utf-8",
    Server: "nginx",
    "CF-Mitigated": "challenge",
    "Set-Cookie": "secret=123",
    "X-Amzn-Waf-Action": "captcha",
  });
  assert.deepEqual(subset, {
    "content-type": "text/html; charset=utf-8",
    server: "nginx",
    "cf-mitigated": "challenge",
    "x-amzn-waf-action": "captcha",
  });
});

test("proxy credentials are strictly redacted on scrape errors", async () => {
  const proxyUrl = "http://user-session-555:myS3cretPass!@proxy.example.org:8080";
  const { baseUrl, close } = await startTestServer({
    cgroupPaths: ["/nonexistent"],
    async scrapeFn(req) {
      throw new Error(`proxy error on ${req.proxy_url} (user-session-555 / myS3cretPass!)`);
    },
  });

  try {
    const { status, body } = await postScrape(baseUrl, {
      url: "https://example.com/",
      proxy_url: proxyUrl,
    });
    assert.equal(status, 200);
    assert.equal(body.http_status, 0);
    assert.equal(body.error_kind, "proxy_error");
    const serialized = JSON.stringify(body);
    assert.ok(!serialized.includes("user-session-555"));
    assert.ok(!serialized.includes("myS3cretPass!"));
    assert.ok(body.error_message.includes("<redacted>"));
  } finally {
    await close();
  }

  assert.deepEqual(parseProxyUrl(proxyUrl), {
    server: "http://proxy.example.org:8080",
    username: "user-session-555",
    password: "myS3cretPass!",
  });
  assert.ok(!scrubProxyCredentials("bad myS3cretPass!", proxyUrl).includes("myS3cretPass!"));
});

test("screenshot 1280x720 enforcement and corrupt input never poisons encoder", async () => {
  assert.deepEqual(parseWebpDimensions(SAMPLE_1280X720_WEBP_BUF), { width: 1280, height: 720 });
  assert.deepEqual(parseWebpDimensions(SAMPLE_1X1_WEBP_BUF), { width: 1, height: 1 });

  // Fake sharp encoder that fails on corrupt input and resizes non-1280x720 images to 1280x720.
  let resizeCalls = 0;
  let sharpInvocations = 0;
  const fakeSharp = (buf) => {
    sharpInvocations += 1;
    const isCorrupt = buf.toString("utf8") === "invalid-image-bytes";
    const pipeline = {
      async metadata() {
        if (isCorrupt) throw new Error("corrupt image header");
        return { width: 1600, height: 900 };
      },
      resize(w, h, opts) {
        assert.equal(w, 1280);
        assert.equal(h, 720);
        assert.equal(opts.fit, "cover");
        resizeCalls += 1;
        return pipeline;
      },
      webp({ quality }) {
        assert.equal(quality, 75);
        return {
          async toBuffer() {
            return SAMPLE_1280X720_WEBP_BUF;
          },
        };
      },
    };
    return pipeline;
  };
  const sharpLoader = async () => fakeSharp;

  // Verify direct encoder call handles corrupt input, then succeeds on subsequent PNG buffer.
  assert.equal(await encodeScreenshotWebpB64(Buffer.from("invalid-image-bytes"), { sharpLoader }), "");
  const converted = await encodeScreenshotWebpB64(Buffer.from("fake-1600x900-png"), { sharpLoader });
  assert.equal(converted, SAMPLE_1280X720_WEBP_B64);
  assert.equal(resizeCalls, 1);

  // Verify full HTTP server round-trip: corrupt image first, then valid resized image.
  let callNum = 0;
  const browserSrv = await startTestServer({
    supportsScreenshots: true,
    cgroupPaths: ["/nonexistent"],
    sharpLoader,
    async scrapeFn(req) {
      callNum += 1;
      const shot = callNum === 1
        ? Buffer.from("invalid-image-bytes")
        : Buffer.from("fake-1600x900-png");
      return {
        http_status: 200,
        final_url: req.url,
        html: "<p>Shot</p>",
        screenshot_bytes: shot,
      };
    },
  });

  try {
    const corrupt = await postScrape(browserSrv.baseUrl, {
      url: "https://example.com/corrupt",
      capture_screenshot: true,
    });
    assert.equal(corrupt.status, 200);
    assert.equal(corrupt.body.http_status, 200);
    assert.equal(corrupt.body.error_kind, "");
    assert.equal("screenshot_webp_b64" in corrupt.body, false);

    const off = await postScrape(browserSrv.baseUrl, {
      url: "https://example.com/off",
      capture_screenshot: false,
    });
    assert.equal("screenshot_webp_b64" in off.body, false);

    const on = await postScrape(browserSrv.baseUrl, {
      url: "https://example.com/ok",
      capture_screenshot: true,
    });
    assert.equal(on.body.screenshot_webp_b64, SAMPLE_1280X720_WEBP_B64);
    assert.ok(sharpInvocations >= 4);
  } finally {
    await browserSrv.close();
  }

  // HTTP-only adapter omits screenshot even if capture_screenshot=true.
  const noShotSrv = await startTestServer({
    supportsScreenshots: false,
    cgroupPaths: ["/nonexistent"],
    async scrapeFn(req) {
      return {
        http_status: 200,
        final_url: req.url,
        html: "<p>NoShot</p>",
        screenshot_bytes: SAMPLE_1280X720_WEBP_BUF,
      };
    },
  });
  try {
    const res = await postScrape(noShotSrv.baseUrl, {
      url: "https://example.com/",
      capture_screenshot: true,
    });
    assert.equal("screenshot_webp_b64" in res.body, false);
  } finally {
    await noShotSrv.close();
  }
});

test("firecrawl adapter fails closed on unsupported per-request proxy_url and never fabricates HTTP 200", async () => {
  let fetchCalls = 0;
  const mockFetch = async () => {
    fetchCalls += 1;
    return {
      status: 200,
      ok: true,
      async text() {
        return JSON.stringify({
          success: true,
          data: {
            html: "<html><head><title>Blocked</title></head><body>Access Denied</body></html>",
            metadata: { sourceURL: "https://example.com/" },
          },
        });
      },
    };
  };

  const scrapeFailClosed = createFirecrawlScrapeFn({
    apiUrl: "http://127.0.0.1:3002",
    proxyEnforcedGatewayUrl: "",
    fetchImpl: mockFetch,
  });

  // 1. Providing proxy_url without FIRECRAWL_PROXY_ENFORCED_GATEWAY_URL MUST fail closed with zero fetch calls.
  const proxyRes = await scrapeFailClosed({
    url: "https://example.com/",
    proxy_url: "http://user-session-1:secret@proxy.example.net:8000",
    timeout_ms: 5000,
    capture_screenshot: false,
  });
  assert.equal(fetchCalls, 0);
  assert.equal(proxyRes.http_status, 0);
  assert.equal(proxyRes.error_kind, "proxy_error");

  // 2. Direct call (no proxy_url) calls Firecrawl and preserves missing statusCode as 0 (never fabricates 200).
  const directRes = await scrapeFailClosed({
    url: "https://example.com/",
    proxy_url: "",
    timeout_ms: 5000,
    capture_screenshot: false,
  });
  assert.equal(fetchCalls, 1);
  assert.equal(directRes.http_status, 0);
  assert.equal(directRes.error_kind ?? "", "");

  // 3. With explicit proxyEnforcedGatewayUrl, proxy requests route to the gateway URL (not apiUrl).
  let calledUrl = "";
  const scrapeViaGateway = createFirecrawlScrapeFn({
    apiUrl: "http://127.0.0.1:3002",
    proxyEnforcedGatewayUrl: "http://127.0.0.1:3999",
    fetchImpl: async (url) => {
      calledUrl = String(url);
      return mockFetch();
    },
  });
  await scrapeViaGateway({
    url: "https://example.com/",
    proxy_url: "http://user-session-2:secret@proxy.example.net:8000",
    timeout_ms: 5000,
    capture_screenshot: false,
  });
  assert.equal(calledUrl, "http://127.0.0.1:3999/v2/scrape");
});

test("stack_cgroup downgrades cleanly to container_cgroup with true adapter peak when sidecar disappears mid-attempt", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "proxier-stack-mid-"));
  const primary = path.join(dir, "primary.current");
  const sidecar = path.join(dir, "sidecar.current");
  // Initial: adapter = 100 MiB, sidecar = 50 MiB -> 150 MiB stack_cgroup
  fs.writeFileSync(primary, `${100 * 1024 * 1024}\n`, "utf8");
  fs.writeFileSync(sidecar, `${50 * 1024 * 1024}\n`, "utf8");

  const { baseUrl, close } = await startTestServer({
    cgroupScope: "stack_cgroup",
    cgroupPaths: [primary],
    extraCgroupPaths: [sidecar],
    sampleIntervalMs: 10,
    async scrapeFn(req) {
      await delay(25);
      // Sidecar disappears and adapter climbs to 200 MiB mid-attempt.
      fs.unlinkSync(sidecar);
      fs.writeFileSync(primary, `${200 * 1024 * 1024}\n`, "utf8");
      await delay(30);
      return { http_status: 200, final_url: req.url, html: "<p>downgraded</p>" };
    },
  });

  try {
    const { status, body } = await postScrape(baseUrl, { url: "https://example.com/" });
    assert.equal(status, 200);
    assert.equal(body.memory_scope, "container_cgroup");
    assert.equal(body.peak_memory_mb, 200);
  } finally {
    await close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("healthz reports normalized tool_version and resolvePackageVersion reads pinned package.json", async () => {
  assert.equal(normalizeToolVersion("v1.65.2\n"), "1.65.2");
  assert.equal(normalizeToolVersion("V2.8.0"), "2.8.0");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proxier-node-ver-"));
  try {
    fs.writeFileSync(
      path.join(tmpDir, "package.json"),
      JSON.stringify({ dependencies: { playwright: "1.65.2" } }),
    );
    assert.equal(resolvePackageVersion("playwright", { baseDir: tmpDir }), "1.65.2");

    const nmDir = path.join(tmpDir, "node_modules", "playwright");
    fs.mkdirSync(nmDir, { recursive: true });
    fs.writeFileSync(path.join(nmDir, "package.json"), JSON.stringify({ version: "1.65.3" }));
    assert.equal(resolvePackageVersion("playwright", { baseDir: tmpDir }), "1.65.3");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const { baseUrl, close } = await startTestServer({
    adapterSlug: "playwright",
    toolVersion: "v1.65.2",
    cgroupPaths: ["/nonexistent/cgroup"],
    async scrapeFn(req) {
      return { http_status: 200, final_url: req.url, html: "<p>ok</p>" };
    },
  });
  try {
    const resp = await fetch(`${baseUrl}/healthz`);
    assert.equal(resp.status, 200);
    assert.deepEqual(await resp.json(), {
      status: "ok",
      adapter: "playwright",
      tool_version: "1.65.2",
    });
  } finally {
    await close();
  }
});

test("navigateAndCapturePlaywright tracks final main-frame response across challenge reload and retries navigating content()", async () => {
  const { navigateAndCapturePlaywright, filterHeadersSubset } = await import("./node_runtime.mjs");

  const filtered = filterHeadersSubset({
    "Content-Type": "text/html",
    "X-PX-Blocked": "1",
    "X-Iinfo": "12-34",
    "X-Amzn-Errortype": "WAF",
    "X-Kpsdk-V": "v1",
  });
  assert.equal(filtered["x-px-blocked"], "1");
  assert.equal(filtered["x-iinfo"], "12-34");
  assert.equal(filtered["x-amzn-errortype"], "WAF");
  assert.equal(filtered["x-kpsdk-v"], "v1");

  const mainFrame = { id: "main" };
  const subFrame = { id: "sub" };
  const listeners = [];
  let step = 0;
  let contentCalls = 0;
  let currentUrl = "https://example.com/item";

  const makeResp = (status, headers, url, frame, isNav = true) => ({
    status: () => status,
    headers: () => headers,
    url: () => url,
    frame: () => frame,
    request: () => ({ isNavigationRequest: () => isNav }),
  });

  const fakePage = {
    mainFrame: () => mainFrame,
    url: () => currentUrl,
    on: (ev, fn) => {
      if (ev === "response") listeners.push(fn);
    },
    async goto(url) {
      const initial = makeResp(403, { "cf-mitigated": "challenge", "content-type": "text/html" }, url, mainFrame, true);
      for (const fn of listeners) fn(initial);
      for (const fn of listeners) fn(makeResp(200, { "content-type": "text/html" }, "https://sub.example.com", subFrame, true));
      return initial;
    },
    async waitForLoadState() {},
    async waitForTimeout() {
      step += 1;
      if (step === 1) {
        currentUrl = "https://example.com/item/123";
        const resolved = makeResp(200, { "content-type": "text/html; charset=utf-8" }, currentUrl, mainFrame, true);
        for (const fn of listeners) fn(resolved);
      }
    },
    async content() {
      contentCalls += 1;
      if (contentCalls === 2) {
        throw new Error("Page.content: Unable to retrieve content because the page is navigating and changing the content.");
      }
      if (step === 0) {
        return "<html><head><title>Just a moment...</title></head><body>Checking browser</body></html>";
      }
      return `<html><head><title>Product 123</title></head><body><h1>Real Product</h1>${"details ".repeat(60)}</body></html>`;
    },
    async title() {
      return step === 0 ? "Just a moment..." : "Product 123";
    },
  };

  const res = await navigateAndCapturePlaywright(
    fakePage,
    { url: "https://example.com/item", proxy_url: "", timeout_ms: 10000, capture_screenshot: false },
    { maxChallengeSettleMs: 5000 },
  );
  assert.equal(res.http_status, 200);
  assert.equal(res.final_url, "https://example.com/item/123");
  assert.equal(res.title, "Product 123");
  assert.equal(res.headers_subset["cf-mitigated"], undefined);
  assert.match(res.html, /Real Product/);
});

test("navigateAndCapturePlaywright reserves capture budget from goto and rescues loaded DOM on load timeout", async () => {
  const { navigateAndCapturePlaywright } = await import("./node_runtime.mjs");
  const mainFrame = { id: "main" };
  const listeners = [];
  let seenGotoTimeout = 0;
  let networkIdleCalled = false;

  const fakePage = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/slow-pixel",
    on: (ev, fn) => {
      if (ev === "response") listeners.push(fn);
    },
    async goto(url, opts) {
      seenGotoTimeout = opts.timeout;
      const resp = {
        status: () => 200,
        headers: () => ({ "content-type": "text/html" }),
        url: () => url,
        frame: () => mainFrame,
        request: () => ({ isNavigationRequest: () => true }),
      };
      for (const fn of listeners) fn(resp);
      throw new Error(`TimeoutError: page.goto: Timeout ${opts.timeout}ms exceeded.`);
    },
    async waitForLoadState(state) {
      if (state === "networkidle") networkIdleCalled = true;
    },
    async content() {
      return `<html><head><title>Rescued</title></head><body><h1>Catalog</h1>${"item ".repeat(60)}</body></html>`;
    },
    async title() {
      return "Rescued";
    },
  };

  const res = await navigateAndCapturePlaywright(fakePage, {
    url: "https://example.com/slow-pixel",
    proxy_url: "",
    timeout_ms: 30000,
    capture_screenshot: false,
  });
  assert.equal(res.http_status, 200);
  assert.equal(res.title, "Rescued");
  assert.equal(networkIdleCalled, false);
  assert.ok(seenGotoTimeout <= 26500 && seenGotoTimeout >= 24000, `unexpected gotoTimeout=${seenGotoTimeout}`);

  // With only 40ms remaining, title read and navigation never overrun the deadline.
  const t0 = Date.now();
  const tightPage = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/tight",
    on: () => {},
    async content() {
      return "<html><body>ok</body></html>";
    },
    async title() {
      await new Promise((r) => setTimeout(r, 400));
      return "Late Title";
    },
  };
  const tightRes = await navigateAndCapturePlaywright(
    tightPage,
    { url: "https://example.com/tight", proxy_url: "", timeout_ms: 1000, capture_screenshot: false },
    { skipGoto: true, deadlineMs: Date.now() + 45 },
  );
  assert.equal(tightRes.title, "");
  assert.ok(Date.now() - t0 < 160, `title read overran tight deadline: ${Date.now() - t0}ms`);

  // With only 10ms remaining, safePageContent must time out rather than waiting for a 50ms floor.
  const { safePageContent } = await import("./node_runtime.mjs");
  const slowContentPage = {
    async content() {
      await new Promise((r) => setTimeout(r, 45));
      return "<html>late</html>";
    },
  };
  await assert.rejects(
    () => safePageContent(slowContentPage, 1, Date.now() + 10),
    (err) => err && err.name === "TimeoutError",
  );

  // Goto timeout fallback must reuse already-captured partialHtml without failing on a second read.
  let contentReads = 0;
  const oncePage = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/once",
    on: (ev, fn) => {
      if (ev === "response") {
        oncePage._fn = fn;
      }
    },
    async goto(url, opts) {
      oncePage._fn?.({
        status: () => 200,
        headers: () => ({ "content-type": "text/html" }),
        url: () => url,
        frame: () => mainFrame,
        request: () => ({ isNavigationRequest: () => true }),
      });
      throw new Error(`TimeoutError: page.goto: Timeout ${opts.timeout}ms exceeded.`);
    },
    async content() {
      contentReads += 1;
      if (contentReads === 1) {
        return `<html><head><title>Once</title></head><body><h1>First Read</h1>${"x ".repeat(120)}</body></html>`;
      }
      throw new Error("TimeoutError: second read timed out");
    },
    async title() {
      return "Once";
    },
  };
  const onceRes = await navigateAndCapturePlaywright(oncePage, {
    url: "https://example.com/once",
    proxy_url: "",
    timeout_ms: 5000,
    capture_screenshot: false,
  });
  assert.equal(onceRes.http_status, 200);
  assert.equal(contentReads, 1);
  assert.match(onceRes.html, /First Read/);
});

test("firecrawl captured-error branch still fails closed when proxy gateway saw zero forwarded requests", async () => {
  const { createFirecrawlScrapeFn } = await import("../firecrawl/app.mjs");
  const fakeGateway = {
    isRunning: () => true,
    beginSession: () => ({
      getForwardedRequests: () => 0,
      end: () => {},
    }),
    waitForQuiet: async () => {},
  };
  const scrapeFn = createFirecrawlScrapeFn({
    apiUrl: "http://127.0.0.1:3999",
    proxyGateway: fakeGateway,
    playwrightUrl: "",
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          success: false,
          error: "blocked",
          data: {
            html: "<html><body>Access Denied</body></html>",
            metadata: { statusCode: 403, sourceURL: "https://example.com/" },
          },
        }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      ),
  });
  const res = await scrapeFn({
    url: "https://example.com/",
    proxy_url: "http://u:p@go-engine:8081",
    timeout_ms: 5000,
    capture_screenshot: false,
  });
  assert.equal(res.error_kind, "proxy_error");
  assert.equal(res.http_status, 0);
});

test("looksLikeChallenge detects Amazon continue-shopping, client challenge, and verifying the device interstitials", async () => {
  const { looksLikeChallenge } = await import("./node_runtime.mjs");

  assert.equal(
    looksLikeChallenge(
      200,
      { "content-type": "text/html" },
      "Amazon.com",
      "<html><head><title>Amazon.com</title></head><body><h4>Click the button below to continue shopping</h4><button>Continue shopping</button></body></html>",
    ),
    true,
  );
  assert.equal(
    looksLikeChallenge(
      200,
      { "content-type": "text/html" },
      "Amazon.com",
      "<html><head><title>Amazon.com</title></head><body><p>Enter the characters you see below</p></body></html>",
    ),
    true,
  );
  assert.equal(
    looksLikeChallenge(
      200,
      { "content-type": "text/html" },
      "Client Challenge",
      "<html><head><title>Client Challenge</title></head><body><div>Please wait while we verify your request...</div></body></html>",
    ),
    true,
  );
  assert.equal(
    looksLikeChallenge(
      200,
      { "content-type": "text/html" },
      "Security Check",
      "<html><body><div class='spinner'>Verifying the device, please wait...</div></body></html>",
    ),
    true,
  );
  // Real large content page without challenge markers must NOT trigger challenge settle.
  const largeRealHtml = `<html><head><title>Catalog</title></head><body><h1>Products</h1>${"Great running shoes and customer reviews. ".repeat(1600)}</body></html>`;
  assert.equal(
    looksLikeChallenge(200, { "content-type": "text/html" }, "Catalog", largeRealHtml),
    false,
  );

  // HTTP 200 storefront with normal visible text + hidden DOM elements containing each
  // new phrase must NOT trigger challenge settle when rendered text is available.
  const storefrontRendered = "Welcome to Acme Store. Browse running shoes, jackets, and outdoor gear in stock today.";
  for (const hiddenPhrase of [
    "Click the button below to continue shopping",
    "Client Challenge",
    "Verifying the device",
  ]) {
    const storefrontHtml = `<html><head><title>Acme Store</title></head><body><div style="display:none">${hiddenPhrase}</div><main>${storefrontRendered}</main></body></html>`;
    assert.equal(
      looksLikeChallenge(200, { "content-type": "text/html" }, "Acme Store", storefrontHtml, storefrontRendered),
      false,
      `hidden phrase ${JSON.stringify(hiddenPhrase)} must not stall genuine storefront`,
    );
  }

  // HTTP 200 guide titled "Verifying the Device — Setup Guide" with rich visible body
  // must NOT trigger challenge settle (with or without renderedText).
  const guideText = `Verifying the Device — Setup Guide. ${"Follow these step-by-step instructions to pair your hardware token, confirm certificate trust, and validate connectivity across your local network. ".repeat(6)}`.trim();
  const guideHtml = `<html><head><title>Verifying the Device — Setup Guide</title></head><body><article><h1>Verifying the Device — Setup Guide</h1><p>${guideText}</p></article></body></html>`;
  assert.equal(
    looksLikeChallenge(200, { "content-type": "text/html" }, "Verifying the Device — Setup Guide", guideHtml, guideText),
    false,
  );
  assert.equal(
    looksLikeChallenge(200, { "content-type": "text/html" }, "Verifying the Device — Setup Guide", guideHtml),
    false,
  );

  // Actual thin interstitials with rendered text MUST still trigger challenge settle.
  assert.equal(
    looksLikeChallenge(
      200,
      { "content-type": "text/html" },
      "Amazon.com",
      "<html><head><title>Amazon.com</title></head><body><h4>Click the button below to continue shopping</h4><button>Continue shopping</button></body></html>",
      "Click the button below to continue shopping Continue shopping",
    ),
    true,
  );
  assert.equal(
    looksLikeChallenge(
      200,
      { "content-type": "text/html" },
      "Client Challenge",
      "<html><head><title>Client Challenge</title></head><body>Please wait...</body></html>",
      "Please wait...",
    ),
    true,
  );
  assert.equal(
    looksLikeChallenge(
      200,
      { "content-type": "text/html" },
      "Security Check",
      "<html><body><div>Verifying the device...</div></body></html>",
      "Verifying the device...",
    ),
    true,
  );
});

test("rendered innerText is preferred over hidden-DOM raw HTML boilerplate across HTTP /scrape", async () => {
  const { navigateAndCapturePlaywright } = await import("./node_runtime.mjs");
  const mainFrame = { id: "main" };
  const hiddenBoilerplateHtml = `<html><head><title>Blank Shell</title></head><body><div style="display:none">${"Long hidden nav boilerplate text that should never count as visible content. ".repeat(20)}</div></body></html>`;

  const blankPage = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/blank-shell",
    on: (ev, fn) => {
      if (ev === "response") blankPage._onResp = fn;
    },
    async goto(url) {
      const resp = {
        status: () => 200,
        headers: () => ({ "content-type": "text/html; charset=utf-8" }),
        url: () => url,
        frame: () => mainFrame,
        request: () => ({ isNavigationRequest: () => true }),
      };
      blankPage._onResp?.(resp);
      return resp;
    },
    async waitForLoadState() {},
    async evaluate() {
      return {
        html: hiddenBoilerplateHtml,
        innerText: "",
        title: "Blank Shell",
        url: "https://example.com/blank-shell",
      };
    },
    async content() {
      return hiddenBoilerplateHtml;
    },
    async title() {
      return "Blank Shell";
    },
  };

  // Run through full createAdapterServer /scrape pipeline to verify buildScrapeResponse
  // does NOT fall back to hidden-DOM HTML stripping when innerText was authoritatively empty.
  const { baseUrl, close } = await startTestServer({
    supportsScreenshots: true,
    cgroupPaths: ["/nonexistent"],
    async scrapeFn(req) {
      return navigateAndCapturePlaywright(blankPage, req, { maxChallengeSettleMs: 0 });
    },
  });

  try {
    const { status, body } = await postScrape(baseUrl, {
      url: "https://example.com/blank-shell",
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(status, 200);
    assert.equal(body.http_status, 200);
    assert.equal(body.title, "Blank Shell");
    assert.equal(body.visible_text_sample, "");
    assert.equal(body.body_bytes, Buffer.byteLength(hiddenBoilerplateHtml, "utf8"));
    assert.equal(body.visible_text_is_rendered, true);
  } finally {
    await close();
  }

  // When JS evaluation fails, fall back cleanly to HTML tag-stripped extraction.
  const fallbackPage = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/fallback",
    on: () => {},
    async evaluate() {
      throw new Error("ReferenceError: evaluate blocked");
    },
    async content() {
      return "<html><head><title>Fallback Page</title></head><body><h1>Fallback Visible Content</h1></body></html>";
    },
    async title() {
      return "Fallback Page";
    },
  };
  const fallbackRes = await navigateAndCapturePlaywright(
    fallbackPage,
    { url: "https://example.com/fallback", proxy_url: "", timeout_ms: 5000, capture_screenshot: false },
    { skipGoto: true, maxChallengeSettleMs: 0 },
  );
  assert.equal(fallbackRes.visible_text_is_rendered, false);
  assert.equal(fallbackRes.visible_text_sample, "Fallback Visible Content");
});

test("screenshot navigation-retry re-synchronizes html, innerText, title, final_url, status, and headers to post-retry frame", async () => {
  const { navigateAndCapturePlaywright } = await import("./node_runtime.mjs");
  const mainFrame = { id: "main" };
  const listeners = [];
  let frameStage = "pre";
  let shotAttempts = 0;

  const makeResp = (status, headers, url) => ({
    status: () => status,
    headers: () => headers,
    url: () => url,
    frame: () => mainFrame,
    request: () => ({ isNavigationRequest: () => true }),
  });

  const fakePage = {
    mainFrame: () => mainFrame,
    url: () => (frameStage === "pre" ? "https://example.com/interstitial" : "https://example.com/product/42"),
    on: (ev, fn) => {
      if (ev === "response") listeners.push(fn);
    },
    async goto(url) {
      const resp = makeResp(403, { "cf-mitigated": "challenge", "content-type": "text/html" }, url);
      for (const fn of listeners) fn(resp);
      return resp;
    },
    async waitForLoadState() {},
    async evaluate() {
      if (frameStage === "pre") {
        return {
          html: "<html><head><title>Old Interstitial</title></head><body><p>Checking</p></body></html>",
          innerText: "Checking",
          title: "Old Interstitial",
          url: "https://example.com/interstitial",
        };
      }
      return {
        html: "<html><head><title>Product 42</title></head><body><h1>Running Shoes $99</h1><p>In stock now.</p></body></html>",
        innerText: "Running Shoes $99 In stock now.",
        title: "Product 42",
        url: "https://example.com/product/42",
      };
    },
    async screenshot() {
      shotAttempts += 1;
      if (shotAttempts === 1) {
        // Navigation fires mid-screenshot!
        frameStage = "post";
        const newResp = makeResp(
          200,
          { "content-type": "text/html; charset=utf-8", server: "origin-app" },
          "https://example.com/product/42",
        );
        for (const fn of listeners) fn(newResp);
        throw new Error("Page.screenshot: execution context was destroyed because the page is navigating");
      }
      return Buffer.from("POST_RETRY_SCREENSHOT_PNG");
    },
  };

  const res = await navigateAndCapturePlaywright(
    fakePage,
    {
      url: "https://example.com/interstitial",
      proxy_url: "",
      timeout_ms: 8000,
      capture_screenshot: true,
    },
    { maxChallengeSettleMs: 0 },
  );

  assert.equal(shotAttempts, 2);
  assert.deepEqual(res.screenshot_bytes, Buffer.from("POST_RETRY_SCREENSHOT_PNG"));
  assert.equal(res.http_status, 200);
  assert.equal(res.final_url, "https://example.com/product/42");
  assert.equal(res.title, "Product 42");
  assert.equal(res.visible_text_sample, "Running Shoes $99 In stock now.");
  assert.equal(res.visible_text_is_rendered, true);
  assert.equal(res.headers_subset["cf-mitigated"], undefined);
  assert.equal(res.headers_subset.server, "origin-app");
  assert.match(res.html, /Running Shoes \$99/);
});

test("readRenderedSnapshot and post-screenshot sync strictly respect remaining deadline budget", async () => {
  const { navigateAndCapturePlaywright, readRenderedSnapshot } = await import("./node_runtime.mjs");
  const mainFrame = { id: "main" };

  // 1. Slow evaluate inside readRenderedSnapshot aborts at deadline without overrunning.
  const t0 = Date.now();
  const slowEvalPage = {
    url: () => "https://example.com/slow-eval",
    async evaluate() {
      await new Promise((r) => setTimeout(r, 500));
      return { html: "<html>late</html>", innerText: "late", title: "Late", url: "https://example.com/slow-eval" };
    },
    async content() {
      return "<html><body>fallback</body></html>";
    },
    async title() {
      return "Fallback";
    },
  };
  const snap = await readRenderedSnapshot(slowEvalPage, Date.now() + 45, {
    retries: 1,
    fallbackHtml: "<html><body>cached</body></html>",
    allowContentFallback: false,
  });
  assert.ok(Date.now() - t0 < 150, `readRenderedSnapshot overran deadline: ${Date.now() - t0}ms`);
  assert.equal(snap.html, "<html><body>cached</body></html>");
  assert.equal(snap.hasInnerText, false);

  // 2. Post-screenshot sync never overruns tight deadline and preserves pre-screenshot frame.
  let evalCalls = 0;
  const t1 = Date.now();
  const tightPostShotPage = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/tight-shot",
    on: () => {},
    async evaluate() {
      evalCalls += 1;
      if (evalCalls === 1) {
        return {
          html: `<html><head><title>Hydrated</title></head><body><p>${"Visible item ".repeat(30)}</p></body></html>`,
          innerText: "Visible item ".repeat(30).trim(),
          title: "Hydrated",
          url: "https://example.com/tight-shot",
        };
      }
      await new Promise((r) => setTimeout(r, 500));
      return { html: "<html>late</html>", innerText: "late", title: "Late", url: "https://example.com/tight-shot" };
    },
    async screenshot() {
      // Consume almost all remaining budget so post-screenshot read has ~35ms or less.
      await new Promise((r) => setTimeout(r, 270));
      return Buffer.from("SHOT");
    },
  };
  const res = await navigateAndCapturePlaywright(
    tightPostShotPage,
    { url: "https://example.com/tight-shot", proxy_url: "", timeout_ms: 1000, capture_screenshot: true },
    { skipGoto: true, deadlineMs: Date.now() + 300, maxChallengeSettleMs: 0 },
  );
  assert.ok(Date.now() - t1 < 420, `post-screenshot sync overran tight deadline: ${Date.now() - t1}ms`);
  assert.equal(res.title, "Hydrated");
  assert.match(res.visible_text_sample, /^Visible item/);
  assert.deepEqual(res.screenshot_bytes, Buffer.from("SHOT"));
});

test("drifted or retried screenshot is dropped when post-screenshot refresh fails, expires, or crosses another navigation", async () => {
  const { navigateAndCapturePlaywright } = await import("./node_runtime.mjs");
  const mainFrame = { id: "main" };

  const makeResp = (status, headers, url) => ({
    status: () => status,
    headers: () => headers,
    url: () => url,
    frame: () => mainFrame,
    request: () => ({ isNavigationRequest: () => true }),
  });

  // 1. Exact reproduction: Page A returns 403, navigation retry captures Page B's screenshot,
  //    post-screenshot DOM read fails -> screenshot MUST be null (never Page B shot + Page A 403).
  {
    const listeners = [];
    let stage = "pageA";
    let shotAttempts = 0;
    const page = {
      mainFrame: () => mainFrame,
      url: () => (stage === "pageA" ? "https://example.com/a" : "https://example.com/b"),
      on: (ev, fn) => {
        if (ev === "response") listeners.push(fn);
      },
      async goto(url) {
        const r = makeResp(403, { "cf-mitigated": "challenge", "content-type": "text/html" }, url);
        for (const fn of listeners) fn(r);
        return r;
      },
      async waitForLoadState() {},
      async evaluate() {
        if (stage === "pageA") {
          return {
            html: "<html><head><title>Blocked A</title></head><body>Access Denied</body></html>",
            innerText: "Access Denied",
            title: "Blocked A",
            url: "https://example.com/a",
          };
        }
        throw new Error("Target crashed during post-screenshot DOM read");
      },
      async content() {
        throw new Error("Target crashed during post-screenshot content()");
      },
      async screenshot() {
        shotAttempts += 1;
        if (shotAttempts === 1) {
          stage = "pageB";
          const rB = makeResp(200, { "content-type": "text/html" }, "https://example.com/b");
          for (const fn of listeners) fn(rB);
          throw new Error("Page.screenshot: execution context was destroyed because the page is navigating");
        }
        return Buffer.from("PAGE_B_PNG");
      },
    };
    const res = await navigateAndCapturePlaywright(
      page,
      { url: "https://example.com/a", proxy_url: "", timeout_ms: 8000, capture_screenshot: true },
      { maxChallengeSettleMs: 0 },
    );
    assert.equal(shotAttempts, 2);
    assert.equal(res.http_status, 403);
    assert.equal(res.final_url, "https://example.com/a");
    assert.equal(res.screenshot_bytes, null);
  }

  // 2. Post-screenshot refresh skipped due to exhausted budget after drift -> screenshot MUST be null.
  {
    const listeners = [];
    let stage = "pageA";
    let shotAttempts = 0;
    const page = {
      mainFrame: () => mainFrame,
      url: () => (stage === "pageA" ? "https://example.com/a" : "https://example.com/b"),
      on: (ev, fn) => {
        if (ev === "response") listeners.push(fn);
      },
      async goto(url) {
        const r = makeResp(403, { "content-type": "text/html" }, url);
        for (const fn of listeners) fn(r);
        return r;
      },
      async waitForLoadState() {},
      async evaluate() {
        return {
          html: "<html><head><title>Page A</title></head><body>Page A</body></html>",
          innerText: "Page A",
          title: "Page A",
          url: "https://example.com/a",
        };
      },
      async screenshot() {
        shotAttempts += 1;
        if (shotAttempts === 1) {
          stage = "pageB";
          const rB = makeResp(200, { "content-type": "text/html" }, "https://example.com/b");
          for (const fn of listeners) fn(rB);
          throw new Error("Page.screenshot: page is navigating");
        }
        // Burn remaining budget so post-screenshot refresh is skipped.
        await new Promise((r) => setTimeout(r, 340));
        return Buffer.from("PAGE_B_PNG");
      },
    };
    const res = await navigateAndCapturePlaywright(
      page,
      { url: "https://example.com/a", proxy_url: "", timeout_ms: 2000, capture_screenshot: true },
      { deadlineMs: Date.now() + 360, maxChallengeSettleMs: 0 },
    );
    assert.equal(shotAttempts, 2);
    assert.equal(res.http_status, 403);
    assert.equal(res.screenshot_bytes, null);
  }

  // 3. Post-screenshot refresh crosses yet another navigation (Page B -> Page C) -> screenshot MUST be null.
  {
    const listeners = [];
    let stage = "pageA";
    let shotAttempts = 0;
    let postEvalCalls = 0;
    const page = {
      mainFrame: () => mainFrame,
      url: () => `https://example.com/${stage}`,
      on: (ev, fn) => {
        if (ev === "response") listeners.push(fn);
      },
      async goto(url) {
        const r = makeResp(403, { "content-type": "text/html" }, url);
        for (const fn of listeners) fn(r);
        return r;
      },
      async waitForLoadState() {},
      async evaluate() {
        if (stage === "pageA") {
          return {
            html: "<html><head><title>Page A</title></head><body>A</body></html>",
            innerText: "A",
            title: "Page A",
            url: "https://example.com/pageA",
          };
        }
        postEvalCalls += 1;
        if (postEvalCalls === 1) {
          // Page C navigates mid-refresh!
          stage = "pageC";
          const rC = makeResp(200, { "content-type": "text/html" }, "https://example.com/pageC");
          for (const fn of listeners) fn(rC);
        }
        return {
          html: "<html><head><title>Page C</title></head><body>C</body></html>",
          innerText: "C",
          title: "Page C",
          url: "https://example.com/pageC",
        };
      },
      async screenshot() {
        shotAttempts += 1;
        if (shotAttempts === 1) {
          stage = "pageB";
          const rB = makeResp(200, { "content-type": "text/html" }, "https://example.com/pageB");
          for (const fn of listeners) fn(rB);
          throw new Error("Page.screenshot: execution context was destroyed because the page is navigating");
        }
        return Buffer.from("PAGE_B_PNG");
      },
    };
    const res = await navigateAndCapturePlaywright(
      page,
      { url: "https://example.com/pageA", proxy_url: "", timeout_ms: 8000, capture_screenshot: true },
      { maxChallengeSettleMs: 0 },
    );
    assert.equal(shotAttempts, 2);
    assert.equal(res.screenshot_bytes, null);
  }

  // Case 4: Page A 403 -> screenshot retry captures Page B while tracker advances to Page C
  // BEFORE screenshot() returns -> drop screenshot so Page B pixels never pair with Page C DOM.
  {
    const listeners = [];
    let stage = "pageA";
    let shotAttempts = 0;
    const page = {
      mainFrame: () => mainFrame,
      url: () => (stage === "pageA" ? "https://example.com/a" : stage === "pageB" ? "https://example.com/b" : "https://example.com/c"),
      on: (ev, fn) => { if (ev === "response") listeners.push(fn); },
      async goto(url) {
        const r = makeResp(403, { "content-type": "text/html" }, url);
        for (const fn of listeners) fn(r);
        return r;
      },
      async waitForLoadState() {},
      async evaluate() {
        return {
          html: `<html><head><title>${stage}</title></head><body>${stage}</body></html>`,
          innerText: stage,
          title: stage,
          url: `https://example.com/${stage}`,
        };
      },
      async screenshot() {
        shotAttempts += 1;
        if (shotAttempts === 1) {
          stage = "pageB";
          const rB = makeResp(200, { "content-type": "text/html" }, "https://example.com/b");
          for (const fn of listeners) fn(rB);
          throw new Error("Page.screenshot: execution context was destroyed because the page is navigating");
        }
        // Tracker advances to Page C while Page B screenshot call is in flight!
        stage = "pageC";
        const rC = makeResp(200, { "content-type": "text/html" }, "https://example.com/c");
        for (const fn of listeners) fn(rC);
        return Buffer.from("PAGE_B_PIXELS");
      },
    };
    const res = await navigateAndCapturePlaywright(
      page,
      { url: "https://example.com/a", proxy_url: "", timeout_ms: 8000, capture_screenshot: true },
      { maxChallengeSettleMs: 0 },
    );
    assert.equal(shotAttempts, 2);
    assert.equal(res.screenshot_bytes, null);
    assert.equal(res.final_url, "https://example.com/pageC");
  }

  // Case 5: Same-document SPA route change during post-screenshot refresh (navSeq unchanged)
  // -> drop screenshot so /step1 pixels never pair with /step2 DOM.
  {
    const listeners = [];
    let currentUrl = "https://example.com/step1";
    let evalCalls = 0;
    const page = {
      mainFrame: () => mainFrame,
      url: () => currentUrl,
      on: (ev, fn) => { if (ev === "response") listeners.push(fn); },
      async goto(url) {
        const r = makeResp(200, { "content-type": "text/html" }, url);
        for (const fn of listeners) fn(r);
        return r;
      },
      async waitForLoadState() {},
      async evaluate() {
        evalCalls += 1;
        if (evalCalls >= 2) {
          currentUrl = "https://example.com/step2";
          return {
            html: "<html><head><title>Step 2</title></head><body>Step 2</body></html>",
            innerText: "Step 2",
            title: "Step 2",
            url: "https://example.com/step2",
          };
        }
        return {
          html: "<html><head><title>Step 1</title></head><body>Step 1</body></html>",
          innerText: "Step 1",
          title: "Step 1",
          url: "https://example.com/step1",
        };
      },
      async screenshot() {
        return Buffer.from("STEP1_PNG");
      },
    };
    const res = await navigateAndCapturePlaywright(
      page,
      { url: "https://example.com/step1", proxy_url: "", timeout_ms: 8000, capture_screenshot: true },
      { maxChallengeSettleMs: 0 },
    );
    assert.equal(res.screenshot_bytes, null);
    assert.equal(res.final_url, "https://example.com/step2");
  }
});

test("navigateAndCapturePlaywright captures viewport PNG without passing animations: disabled", async () => {
  const { navigateAndCapturePlaywright } = await import("./node_runtime.mjs");
  const mainFrame = {};
  const listeners = [];
  let seenScreenshotOpts = null;
  const page = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/",
    on(ev, fn) {
      if (ev === "response") listeners.push(fn);
    },
    async goto() {
      const r = {
        status: () => 200,
        url: () => "https://example.com/",
        headers: () => ({ "content-type": "text/html" }),
        request: () => ({ resourceType: () => "document", frame: () => mainFrame }),
      };
      for (const fn of listeners) fn(r);
      return r;
    },
    async waitForLoadState() {},
    async evaluate() {
      return {
        html: "<html><head><title>OK</title></head><body>OK</body></html>",
        innerText: "OK",
        title: "OK",
        url: "https://example.com/",
      };
    },
    async screenshot(opts) {
      seenScreenshotOpts = opts;
      return Buffer.from("NODE_PNG");
    },
  };

  const res = await navigateAndCapturePlaywright(
    page,
    { url: "https://example.com/", proxy_url: "", timeout_ms: 8000, capture_screenshot: true },
    { maxChallengeSettleMs: 0 },
  );
  assert.deepEqual(res.screenshot_bytes, Buffer.from("NODE_PNG"));
  assert.notEqual(seenScreenshotOpts?.animations, "disabled");
});

test("visible_text_chars counts Unicode code points (not UTF-16 code units) and emits visible_text_is_rendered", async () => {
  const { createAdapterServer, extractHtmlMetadata, navigateAndCapturePlaywright } = await import("./node_runtime.mjs");
  const emojiText = "😀".repeat(1000);
  const meta = extractHtmlMetadata(`<html><head><title>Emoji</title></head><body>${emojiText}</body></html>`);
  assert.equal(meta.visibleTextChars, 1000);

  // Verify navigateAndCapturePlaywright itself reports 1000 code points (never 2000 UTF-16 units).
  const mainFrame = {};
  const listeners = [];
  const emojiPage = {
    mainFrame: () => mainFrame,
    url: () => "https://example.com/emoji",
    on(ev, fn) {
      if (ev === "response") listeners.push(fn);
    },
    async goto() {
      const r = {
        status: () => 200,
        url: () => "https://example.com/emoji",
        headers: () => ({ "content-type": "text/html" }),
        request: () => ({ resourceType: () => "document", frame: () => mainFrame }),
      };
      for (const fn of listeners) fn(r);
      return r;
    },
    async waitForLoadState() {},
    async evaluate(fn, arg) {
      // Simulate browser evaluation with real code-point counter.
      return {
        html: `<html><head><title>Emoji</title></head><body>${emojiText}</body></html>`,
        innerText: emojiText,
        innerTextLen: 1000,
        title: "Emoji",
        url: "https://example.com/emoji",
      };
    },
  };
  const navRes = await navigateAndCapturePlaywright(
    emojiPage,
    { url: "https://example.com/emoji", proxy_url: "", timeout_ms: 8000, capture_screenshot: false },
    { maxChallengeSettleMs: 0 },
  );
  assert.equal(navRes.visible_text_chars, 1000);
  assert.equal(navRes.visible_text_is_rendered, true);

  const srv = createAdapterServer({
    adapterSlug: "test-provenance",
    supportsScreenshots: false,
    cgroupPaths: ["/nonexistent"],
    scrapeFn: async (req) => {
      if (req.url.includes("unrendered")) {
        return {
          http_status: 200,
          final_url: req.url,
          title: "Fallback",
          content_type: "text/html",
          body_bytes: 1_200_000,
          html: `<html><head><title>Fallback</title></head><body>${emojiText}</body></html>`,
          visible_text_is_rendered: false,
        };
      }
      return {
        http_status: 200,
        final_url: req.url,
        title: "Rendered",
        content_type: "text/html",
        body_bytes: 1_200_000,
        visible_text_sample: emojiText,
        visible_text_chars: 1000,
        visible_text_is_rendered: true,
      };
    },
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const { port } = srv.address();
    const r1 = await fetch(`http://127.0.0.1:${port}/scrape`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com/rendered", timeout_ms: 5000 }),
    }).then((r) => r.json());
    assert.equal(r1.visible_text_chars, 1000);
    assert.equal(r1.visible_text_is_rendered, true);

    const r2 = await fetch(`http://127.0.0.1:${port}/scrape`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com/unrendered", timeout_ms: 5000 }),
    }).then((r) => r.json());
    assert.equal(r2.visible_text_chars, 1000);
    assert.equal(r2.visible_text_is_rendered, false);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("classifyErrorKind classifies explicit proxy tunnel failures without matching call-log URLs", () => {
  assert.equal(
    classifyErrorKind(new Error("Page.goto: net::ERR_TUNNEL_CONNECTION_FAILED at https://example.com")),
    "proxy_error"
  );
  assert.equal(
    classifyErrorKind(new Error("CONNECT tunnel failed, response 502 (timeout waiting for tunnel)")),
    "proxy_error"
  );
  assert.equal(
    classifyErrorKind(new Error("Navigation timed out after 60000ms")),
    "timeout"
  );
  assert.equal(
    classifyErrorKind(
      new Error(
        'Page.goto: Timeout 60000ms exceeded.\nCall log:\n  - navigating to "https://docs.example.com/errors/ERR_TUNNEL_CONNECTION_FAILED", waiting until "load"'
      )
    ),
    "timeout"
  );
  for (const pathUrl of [
    "https://docs.example.com/errors/ERR_TUNNEL_CONNECTION_FAILED",
    "https://docs.example.com/errors/ERR_PROXY_CONNECTION_FAILED",
    "https://docs.example.com/(draft)/ERR_PROXY_CONNECTION_FAILED",
    "https://docs.example.com/(draft)/ERR_TUNNEL_CONNECTION_FAILED",
    "https://docs.example.com/guide's/ERR_PROXY_CONNECTION_FAILED",
    'https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED"',
    'https://docs.example.com/"label":ERR_TUNNEL_CONNECTION_FAILED',
  ]) {
    assert.equal(
      classifyErrorKind(
        new Error(`Page.goto: net::ERR_NAME_NOT_RESOLVED at ${pathUrl}`)
      ),
      "network_error"
    );
  }
  assert.equal(
    classifyErrorKind(
      new Error('ProxyError: "https://example.com/":net::ERR_TUNNEL_CONNECTION_FAILED')
    ),
    "proxy_error"
  );
  assert.equal(
    classifyErrorKind(
      new Error('DNS resolution failed for "https://docs.example.com/?ref=\\"label\\":ERR_TUNNEL_CONNECTION_FAILED"')
    ),
    "network_error"
  );
});

test("readRenderedSnapshot uses trusted page.url for chrome-error:// and ignores spoofed page-JS URLs", async () => {
  const { readRenderedSnapshot } = await import("./node_runtime.mjs");
  const trustedErrSnap = await readRenderedSnapshot({
    url: () => "chrome-error://chromewebdata/",
    evaluate: async () => ({
      html: "<html><body>ERR_TUNNEL_CONNECTION_FAILED</body></html>",
      innerText: "This site can't be reached ERR_TUNNEL_CONNECTION_FAILED",
      innerTextLen: 54,
      title: "dest.example.net",
      url: "https://dest.example.net/",
    }),
  });
  assert.equal(trustedErrSnap.url, "chrome-error://chromewebdata/");

  const spoofedSnap = await readRenderedSnapshot({
    url: () => "https://docs.example.com/chrome-errors",
    evaluate: async () => ({
      html: "<html><body>ERR_TUNNEL_CONNECTION_FAILED</body></html>",
      innerText: "Docs ERR_TUNNEL_CONNECTION_FAILED",
      innerTextLen: 33,
      title: "Docs",
      url: "chrome-error://chromewebdata/",
    }),
  });
  assert.equal(spoofedSnap.url, "https://docs.example.com/chrome-errors");
});

test("buildScrapeResponse normalizes chrome-error:// proxy pages without erasing ordinary HTTP pages", async () => {
  const neterrorHtml =
    '<html><head><title>dest.example.net</title></head><body id="t" class="neterror"><div id="main-frame-error"><p>There is something wrong with the proxy server.</p><div class="error-code">ERR_PROXY_CONNECTION_FAILED</div></div></body></html>';
  const srv = createAdapterServer({
    adapterSlug: "test-chrome-neterror",
    supportsScreenshots: false,
    scrapeFn: async (req) => {
      if (req.url.includes("chrome-error-page")) {
        return {
          http_status: 200,
          final_url: "chrome-error://chromewebdata/",
          html: neterrorHtml,
        };
      }
      if (req.url.includes("non-proxy-chrome-error-quoted")) {
        return {
          http_status: 0,
          final_url: "chrome-error://chromewebdata/",
          html:
            '<html><head><title>docs.example.com</title></head>' +
            '<body>This site can\'t be reached. The webpage at ' +
            'https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED" might be temporarily down. ' +
            '<div class="error-code">ERR_ADDRESS_UNREACHABLE</div></body></html>',
        };
      }
      if (req.url.includes("non-proxy-chrome-error")) {
        return {
          http_status: 0,
          final_url: "chrome-error://chromewebdata/",
          html:
            '<html><head><title>docs.example.com</title></head>' +
            '<body>This site can\'t be reached. The webpage at ' +
            'https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED" might be temporarily down. ' +
            "ERR_ADDRESS_UNREACHABLE</body></html>",
        };
      }
      if (req.url.includes("textarea-self-close")) {
        return {
          http_status: 200,
          final_url: req.url,
          html: `<html><head><title>Docs</title></head><body><textarea/>${neterrorHtml}</body></html>`,
        };
      }
      if (req.url.includes("template-noscript")) {
        return {
          http_status: 200,
          final_url: req.url,
          html: `<html><head><title>Docs</title></head><body><template><noscript></template></noscript></template>${neterrorHtml}</body></html>`,
        };
      }
      return {
        http_status: 200,
        final_url: req.url,
        html: neterrorHtml,
      };
    },
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const { port } = srv.address();
    const rErr = await fetch(`http://127.0.0.1:${port}/scrape`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com/chrome-error-page", timeout_ms: 5000 }),
    }).then((r) => r.json());
    assert.equal(rErr.error_kind, "proxy_error");
    assert.match(rErr.error_message, /ERR_PROXY_CONNECTION_FAILED/);
    assert.equal(rErr.http_status, 0);
    assert.equal(rErr.visible_text_sample, "");

    for (const nonProxyPath of ["non-proxy-chrome-error", "non-proxy-chrome-error-quoted"]) {
      const rNonProxy = await fetch(`http://127.0.0.1:${port}/scrape`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: `https://example.com/${nonProxyPath}`, timeout_ms: 5000 }),
      }).then((r) => r.json());
      assert.equal(rNonProxy.error_kind, "", nonProxyPath);
    }

    for (const pathSuffix of ["docs", "textarea-self-close", "template-noscript"]) {
      const rDoc = await fetch(`http://127.0.0.1:${port}/scrape`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: `https://example.com/${pathSuffix}`, timeout_ms: 5000 }),
      }).then((r) => r.json());
      assert.equal(rDoc.error_kind, "");
      assert.equal(rDoc.http_status, 200);
      assert.match(rDoc.visible_text_sample, /ERR_PROXY_CONNECTION_FAILED/);
    }
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("/healthz toolVersion callback never overlaps an active or disconnected scrape", async () => {
  let activeOps = 0;
  let maxConcurrentOps = 0;
  let versionCalls = 0;

  let markScrapeStarted;
  const scrapeStarted = new Promise((r) => {
    markScrapeStarted = r;
  });
  let releaseScrape;
  const scrapeGate = new Promise((r) => {
    releaseScrape = r;
  });

  let markVersionStarted;
  const versionStarted = new Promise((r) => {
    markVersionStarted = r;
  });
  let releaseVersion;
  const versionGate = new Promise((r) => {
    releaseVersion = r;
  });
  let blockVersion = false;

  const { baseUrl, close } = await startTestServer({
    cgroupPaths: ["/nonexistent"],
    async scrapeFn(req) {
      activeOps += 1;
      maxConcurrentOps = Math.max(maxConcurrentOps, activeOps);
      try {
        if (req.url.includes("hold-scrape")) {
          markScrapeStarted();
          await scrapeGate;
        }
        return {
          http_status: 200,
          final_url: req.url,
          title: "OK",
          content_type: "text/html",
          html: "<html><body>ok</body></html>",
          visible_text: "ok",
          headers_subset: { "content-type": "text/html" },
        };
      } finally {
        activeOps -= 1;
      }
    },
    async toolVersion() {
      activeOps += 1;
      maxConcurrentOps = Math.max(maxConcurrentOps, activeOps);
      versionCalls += 1;
      try {
        if (blockVersion) {
          markVersionStarted();
          await versionGate;
        }
        return "2.8.0";
      } finally {
        activeOps -= 1;
      }
    },
  });

  try {
    // 1. Start a scrape and disconnect the HTTP client while scrapeFn is still running.
    const abortCtrl = new AbortController();
    const scrapeReq = fetch(`${baseUrl}/scrape`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com/hold-scrape", timeout_ms: 5000 }),
      signal: abortCtrl.signal,
    }).catch(() => {});

    await scrapeStarted;
    abortCtrl.abort();
    await scrapeReq;

    // 2. While the disconnected scrape is still holding the mutex, /healthz must
    // return 200 immediately WITHOUT invoking toolVersion().
    const busyHealth = await fetch(`${baseUrl}/healthz`).then((r) => r.json());
    assert.equal(busyHealth.status, "ok");
    assert.equal(versionCalls, 0);
    assert.equal(maxConcurrentOps, 1);

    // Release the disconnected scrape and let the mutex drain.
    releaseScrape();
    await new Promise((r) => setTimeout(r, 20));

    // 3. Once idle, /healthz runs toolVersion() under the mutex, and a /scrape
    // arriving during toolVersion() waits until toolVersion() completes.
    blockVersion = true;
    const idleHealthPromise = fetch(`${baseUrl}/healthz`).then((r) => r.json());
    await versionStarted;

    const queuedScrapePromise = postScrape(baseUrl, {
      url: "https://example.com/after-healthz",
      timeout_ms: 5000,
    });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(maxConcurrentOps, 1);

    releaseVersion();
    const idleHealth = await idleHealthPromise;
    const queuedScrape = await queuedScrapePromise;
    assert.equal(idleHealth.tool_version, "2.8.0");
    assert.equal(queuedScrape.status, 200);
    assert.equal(versionCalls, 1);
    assert.equal(maxConcurrentOps, 1);
  } finally {
    await close();
  }
});
