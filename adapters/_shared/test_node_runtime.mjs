import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";

import {
  createAdapterServer,
  extractHtmlMetadata,
  filterHeadersSubset,
  parseProxyUrl,
  scrubProxyCredentials,
} from "./node_runtime.mjs";

// Valid minimal 1x1 WebP image (44 bytes: RIFF + WEBP + VP8 keyframe).
const SAMPLE_WEBP_B64 = "UklGRiQAAABXRUJQVlA4IBgAAAAwAQCdASoBAAEAAwA0JaQAA3AA/vuUAAA=";
const SAMPLE_WEBP_BUF = Buffer.from(SAMPLE_WEBP_B64, "base64");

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

test("periodic cgroup sampler captures mid-attempt memory spike and stack_cgroup sum", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proxier-node-cgroup-"));
  const primaryFile = path.join(tmpDir, "memory.current");
  const sidecarFile = path.join(tmpDir, "sidecar.current");
  fs.writeFileSync(primaryFile, String(50 * 1024 * 1024));
  fs.writeFileSync(sidecarFile, String(30 * 1024 * 1024));

  const { baseUrl, close } = await startTestServer({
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
    const { status, body } = await postScrape(baseUrl, { url: "https://example.com/" });
    assert.equal(status, 200);
    assert.equal(body.memory_scope, "stack_cgroup");
    assert.ok(body.peak_memory_mb >= 249 && body.peak_memory_mb <= 251, `got ${body.peak_memory_mb}`);
  } finally {
    await close();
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

test("optional screenshots are included only when requested and supported, never failing attempt", async () => {
  const browserSrv = await startTestServer({
    supportsScreenshots: true,
    cgroupPaths: ["/nonexistent"],
    async scrapeFn(req) {
      return {
        http_status: 200,
        final_url: req.url,
        html: "<p>Shot</p>",
        screenshot_bytes: SAMPLE_WEBP_BUF,
      };
    },
  });

  try {
    const off = await postScrape(browserSrv.baseUrl, {
      url: "https://example.com/",
      capture_screenshot: false,
    });
    assert.equal("screenshot_webp_b64" in off.body, false);

    const on = await postScrape(browserSrv.baseUrl, {
      url: "https://example.com/",
      capture_screenshot: true,
    });
    assert.equal(on.body.screenshot_webp_b64, SAMPLE_WEBP_B64);
  } finally {
    await browserSrv.close();
  }

  const noShotSrv = await startTestServer({
    supportsScreenshots: false,
    cgroupPaths: ["/nonexistent"],
    async scrapeFn(req) {
      return {
        http_status: 200,
        final_url: req.url,
        html: "<p>NoShot</p>",
        screenshot_bytes: SAMPLE_WEBP_BUF,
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

  const corruptSrv = await startTestServer({
    supportsScreenshots: true,
    cgroupPaths: ["/nonexistent"],
    async scrapeFn(req) {
      return {
        http_status: 200,
        final_url: req.url,
        html: "<p>CorruptShot</p>",
        screenshot_bytes: Buffer.from("invalid-image-bytes"),
      };
    },
  });
  try {
    const res = await postScrape(corruptSrv.baseUrl, {
      url: "https://example.com/",
      capture_screenshot: true,
    });
    assert.equal(res.status, 200);
    assert.equal(res.body.http_status, 200);
    assert.equal(res.body.error_kind, "");
    assert.equal("screenshot_webp_b64" in res.body, false);
  } finally {
    await corruptSrv.close();
  }
});
