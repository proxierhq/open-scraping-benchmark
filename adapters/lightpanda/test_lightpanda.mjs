import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import test from "node:test";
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
  assert.equal(resolveTimeoutMs(0), 30000);
  assert.equal(resolveTimeoutMs(-10), 30000);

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
  assert.equal(seenGotoOpts.timeout, 500);
  assert.equal(disconnected, true);
  assert.ok(child.signals.includes("SIGTERM"));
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
