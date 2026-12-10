import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import test from "node:test";
import { createAdapterServer } from "../_shared/node_runtime.mjs";
import { createLightpandaScrapeFn, resolveTimeoutMs } from "./app.mjs";

function makeFakeChild() {
  const child = new EventEmitter();
  child.exitCode = null;
  child.killed = false;
  child.signals = [];
  child.kill = (sig) => {
    child.killed = true;
    child.signals.push(sig);
    if (child.exitCode === null) {
      child.exitCode = 0;
      queueMicrotask(() => child.emit("exit", 0, sig));
    }
  };
  return child;
}

test("lightpanda preserves positive caller timeouts below 5000ms", async () => {
  assert.equal(resolveTimeoutMs(500), 500);
  assert.equal(resolveTimeoutMs(1200), 1200);
  assert.equal(resolveTimeoutMs(0), 60000);
  assert.equal(resolveTimeoutMs(-10), 60000);

  let seenConnectOpts = null;
  let seenGotoOpts = null;
  let disconnected = false;
  const child = makeFakeChild();

  const scrape = createLightpandaScrapeFn({
    spawnImpl: () => child,
    pickFreePortImpl: async () => 19999,
    waitForPortImpl: async () => {},
    connectImpl: async (opts) => {
      seenConnectOpts = opts;
      return {
        createBrowserContext: async () => ({
          newPage: async () => ({
            goto: async (url, gotoOpts) => {
              seenGotoOpts = gotoOpts;
              return { status: () => 200, headers: () => ({ "content-type": "text/html" }) };
            },
            content: async () => "<html><title>Fast</title><body>Hello</body></html>",
            title: async () => "Fast",
            url: () => "https://example.com/",
          }),
        }),
        disconnect: async () => {
          disconnected = true;
        },
      };
    },
    deadlineGraceMs: 100,
  });

  const res = await scrape({ url: "https://example.com/", timeout_ms: 500 });
  assert.equal(res.http_status, 200);
  assert.equal(seenConnectOpts.protocolTimeout, 500);
  assert.ok(seenGotoOpts.timeout > 0 && seenGotoOpts.timeout <= 500, `expected bounded goto timeout <= 500, got ${seenGotoOpts.timeout}`);
  assert.equal(disconnected, true);
  assert.ok(child.signals.includes("SIGTERM"));

  // Verify sub-500ms timeout (e.g. 100ms) is never inflated to a 500ms floor.
  seenGotoOpts = null;
  const res100 = await scrape({ url: "https://example.com/", timeout_ms: 100 });
  assert.equal(res100.http_status, 200);
  assert.ok(seenGotoOpts.timeout > 0 && seenGotoOpts.timeout <= 100, `expected bounded goto timeout <= 100, got ${seenGotoOpts.timeout}`);
});

test("lightpanda late-resolving connect after timeout disconnects without issuing page commands", async () => {
  let resolveConnect;
  let disconnectCalls = 0;
  let contextCalls = 0;
  const child = makeFakeChild();

  const scrape = createLightpandaScrapeFn({
    spawnImpl: () => child,
    pickFreePortImpl: async () => 19998,
    waitForPortImpl: async () => {},
    connectImpl: () =>
      new Promise((resolve) => {
        resolveConnect = resolve;
      }),
    deadlineGraceMs: 10,
  });

  await assert.rejects(
    () => scrape({ url: "https://example.com/", timeout_ms: 40 }),
    /lightpanda scrape exceeded timeout_ms=40/,
  );

  // Now simulate puppeteer.connect() resolving late during/after teardown.
  resolveConnect({
    createBrowserContext: async () => {
      contextCalls += 1;
      throw new Error("should never be called after timeout");
    },
    disconnect: async () => {
      disconnectCalls += 1;
    },
  });

  // Give microtasks time to flush.
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(disconnectCalls, 1);
  assert.equal(contextCalls, 0);
});

test("lightpanda captures rendered innerText with HTML fallback and settles expanded challenges", async () => {
  const child = makeFakeChild();
  let evalCount = 0;

  const scrape = createLightpandaScrapeFn({
    spawnImpl: () => child,
    pickFreePortImpl: async () => 19997,
    waitForPortImpl: async () => {},
    connectImpl: async () => ({
      createBrowserContext: async () => ({
        newPage: async () => ({
          goto: async () => ({ status: () => 200, headers: () => ({ "content-type": "text/html" }) }),
          evaluate: async () => {
            evalCount += 1;
            if (evalCount === 1) {
              return {
                html: "<html><head><title>Check</title></head><body><p>Verifying the device</p></body></html>",
                innerText: "Verifying the device",
                title: "Check",
                url: "https://example.com/check",
              };
            }
            return {
              html: "<html><head><title>Store</title></head><body><div style='display:none'>Hidden Nav</div><main>Rendered Catalog Item with complete product details and availability.</main></body></html>",
              innerText: "Rendered Catalog Item with complete product details and availability.",
              title: "Store",
              url: "https://example.com/store",
            };
          },
          content: async () => "<html><body>fallback</body></html>",
          title: async () => "Store",
          url: () => "https://example.com/store",
        }),
      }),
      disconnect: async () => {},
    }),
    deadlineGraceMs: 200,
  });

  const res = await scrape({ url: "https://example.com/check", timeout_ms: 4000 });
  assert.equal(res.http_status, 200);
  assert.equal(res.title, "Store");
  assert.equal(res.final_url, "https://example.com/store");
  assert.equal(res.visible_text_sample, "Rendered Catalog Item with complete product details and availability.");
  assert.equal(res.visible_text_is_rendered, true);
  assert.equal(evalCount, 2, `expected exactly one challenge settle re-read, got evalCount=${evalCount}`);
});

test("lightpanda preserves authoritative empty innerText over hidden DOM boilerplate", async () => {
  const child = makeFakeChild();
  const hiddenHtml = '<html><head><title>Blank Shell</title></head><body><div style="display:none">Hidden boilerplate</div></body></html>';

  const scrape = createLightpandaScrapeFn({
    spawnImpl: () => child,
    pickFreePortImpl: async () => 19996,
    waitForPortImpl: async () => {},
    connectImpl: async () => ({
      createBrowserContext: async () => ({
        newPage: async () => ({
          goto: async () => ({ status: () => 200, headers: () => ({ "content-type": "text/html; charset=utf-8" }) }),
          evaluate: async () => ({
            html: hiddenHtml,
            innerText: "",
            title: "Blank Shell",
            url: "https://example.com/empty",
          }),
          content: async () => hiddenHtml,
          title: async () => "Blank Shell",
          url: () => "https://example.com/empty",
        }),
      }),
      disconnect: async () => {},
    }),
    deadlineGraceMs: 200,
  });

  const res = await scrape({ url: "https://example.com/empty", timeout_ms: 500 });
  assert.equal(res.http_status, 200);
  assert.equal(res.visible_text_sample, "");
  assert.equal(res.visible_text_is_rendered, true);
  assert.equal(res.body_bytes, Buffer.byteLength(hiddenHtml, "utf8"));

  // Also verify HTTP /scrape round-trip through createAdapterServer preserves empty visible_text_sample.
  const child2 = makeFakeChild();
  const scrape2 = createLightpandaScrapeFn({
    spawnImpl: () => child2,
    pickFreePortImpl: async () => 19995,
    waitForPortImpl: async () => {},
    connectImpl: async () => ({
      createBrowserContext: async () => ({
        newPage: async () => ({
          goto: async () => ({ status: () => 200, headers: () => ({ "content-type": "text/html; charset=utf-8" }) }),
          evaluate: async () => ({
            html: hiddenHtml,
            innerText: "",
            title: "Blank Shell",
            url: "https://example.com/empty",
          }),
          content: async () => hiddenHtml,
          title: async () => "Blank Shell",
          url: () => "https://example.com/empty",
        }),
      }),
      disconnect: async () => {},
    }),
    deadlineGraceMs: 200,
  });

  const server = createAdapterServer({
    adapterSlug: "lightpanda",
    scrapeFn: scrape2,
    supportsScreenshots: false,
    cgroupPaths: ["/nonexistent"],
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const addr = server.address();
    const httpRes = await fetch(`http://127.0.0.1:${addr.port}/scrape`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com/empty", timeout_ms: 500 }),
    });
    assert.equal(httpRes.status, 200);
    const body = await httpRes.json();
    assert.equal(body.visible_text_sample, "");
    assert.equal(body.body_bytes, Buffer.byteLength(hiddenHtml, "utf8"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
