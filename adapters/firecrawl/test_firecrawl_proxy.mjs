import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import test from "node:test";

import { createFirecrawlScrapeFn } from "./app.mjs";
import { createFirecrawlProxyGateway, parseUpstreamProxy } from "./proxy_gateway.mjs";

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const addr = server.address();
      resolve({ host: "127.0.0.1", port: addr.port, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
  });
}

function sendRawConnect({ host, port, authority, proxyAuth = "", extraAfterHeaders = "" }) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host, port }, () => {
      let req = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
      if (proxyAuth) {
        req += `Proxy-Authorization: ${proxyAuth}\r\n`;
      }
      req += "\r\n";
      if (extraAfterHeaders) {
        req += extraAfterHeaders;
      }
      sock.write(req);
    });

    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx !== -1) {
        sock.pause();
        sock.off("data", onData);
        const headers = buf.subarray(0, idx).toString("latin1");
        const firstLine = headers.split("\r\n", 1)[0] || "";
        const m = firstLine.match(/^HTTP\/\d+\.\d+\s+(\d{3})/);
        const statusCode = m ? Number.parseInt(m[1], 10) : 0;
        const remainder = buf.subarray(idx + 4);
        resolve({ statusCode, headers, remainder, socket: sock });
      }
    };
    sock.on("data", onData);
    sock.once("error", reject);
  });
}

function sendProxyHttpGet({ proxyHost, proxyPort, targetUrl, proxyAuth = "" }) {
  return new Promise((resolve, reject) => {
    const headers = { Host: new URL(targetUrl).host };
    if (proxyAuth) {
      headers["Proxy-Authorization"] = proxyAuth;
    }
    const req = http.request(
      {
        host: proxyHost,
        port: proxyPort,
        method: "GET",
        path: targetUrl,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.once("error", reject);
    req.end();
  });
}

test("parseUpstreamProxy validates schemes and builds Basic auth header", () => {
  const parsed = parseUpstreamProxy("http://live-session-abc:top%3Asecret@127.0.0.1:8081");
  assert.equal(parsed.protocol, "http:");
  assert.equal(parsed.hostname, "127.0.0.1");
  assert.equal(parsed.port, 8081);
  assert.equal(
    parsed.basicAuthHeader,
    `Basic ${Buffer.from("live-session-abc:top:secret").toString("base64")}`,
  );

  assert.throws(() => parseUpstreamProxy(""), /required/);
  assert.throws(() => parseUpstreamProxy("socks5://127.0.0.1:1080"), /unsupported/);
  assert.throws(() => parseUpstreamProxy("not-a-url"), /invalid/);
});

test("embedded gateway fails closed when idle and enforces optional authToken", async () => {
  const gw = createFirecrawlProxyGateway({
    bindAddr: "127.0.0.1:0",
    authToken: "gw-secret-token",
  });
  const addr = await gw.start();

  try {
    // Missing auth -> 407 on both HTTP and CONNECT.
    const httpUnauth = await sendProxyHttpGet({
      proxyHost: addr.host,
      proxyPort: addr.port,
      targetUrl: "http://example.com/",
    });
    assert.equal(httpUnauth.statusCode, 407);

    const connUnauth = await sendRawConnect({
      host: addr.host,
      port: addr.port,
      authority: "example.com:443",
    });
    assert.equal(connUnauth.statusCode, 407);
    connUnauth.socket.destroy();

    // Valid auth while idle (no active attempt session) -> 403 fail-closed.
    const validAuth = `Basic ${Buffer.from("firecrawl:gw-secret-token").toString("base64")}`;
    const httpIdle = await sendProxyHttpGet({
      proxyHost: addr.host,
      proxyPort: addr.port,
      targetUrl: "http://example.com/",
      proxyAuth: validAuth,
    });
    assert.equal(httpIdle.statusCode, 403);

    const connIdle = await sendRawConnect({
      host: addr.host,
      port: addr.port,
      authority: "example.com:443",
      proxyAuth: validAuth,
    });
    assert.equal(connIdle.statusCode, 403);
    connIdle.socket.destroy();
  } finally {
    await gw.close();
  }
});

test("embedded gateway routes HTTP and HTTPS CONNECT through per-attempt upstream sessions and propagates SSRF 403", async () => {
  const seenHttpAuths = [];
  const seenConnectAuths = [];
  const seenConnectTargets = [];

  // Mock upstream egressproxy (simulates go-engine:8081).
  const upstreamProxy = http.createServer((req, res) => {
    seenHttpAuths.push(req.headers["proxy-authorization"] || "");
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(`upstream-ok:${req.url}`);
  });

  upstreamProxy.on("connect", (req, clientSocket, head) => {
    seenConnectAuths.push(req.headers["proxy-authorization"] || "");
    seenConnectTargets.push(req.url);
    clientSocket.on("error", () => {});
    clientSocket.once("end", () => clientSocket.destroy());
    if (req.url === "169.254.169.254:443") {
      clientSocket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
      return;
    }
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head && head.length > 0) {
      clientSocket.write(Buffer.concat([Buffer.from("ECHO:"), head]));
    }
    clientSocket.on("data", (chunk) => {
      clientSocket.write(Buffer.concat([Buffer.from("ECHO:"), chunk]));
    });
  });

  const upAddr = await listenServer(upstreamProxy);
  const gw = createFirecrawlProxyGateway({ bindAddr: "127.0.0.1:0" });
  const gwAddr = await gw.start();

  try {
    // Attempt 1 -> session-1
    const s1 = gw.beginSession(`http://live-session-1:tok1@127.0.0.1:${upAddr.port}`);
    try {
      const httpRes = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: "http://example.com/page-1",
      });
      assert.equal(httpRes.statusCode, 200);
      assert.equal(httpRes.body, "upstream-ok:http://example.com/page-1");
      assert.equal(httpRes.headers.connection, "close");

      // Tunnel with pre-buffered head bytes.
      const connRes = await sendRawConnect({
        host: gwAddr.host,
        port: gwAddr.port,
        authority: "example.com:443",
        extraAfterHeaders: "PING-1",
      });
      assert.equal(connRes.statusCode, 200);
      const echoed = await new Promise((resolve) => {
        if (connRes.remainder.length > 0) {
          resolve(connRes.remainder.toString("utf8"));
          return;
        }
        connRes.socket.once("data", (d) => resolve(d.toString("utf8")));
        connRes.socket.resume();
      });
      assert.equal(echoed, "ECHO:PING-1");
      connRes.socket.destroy();

      // SSRF 403 from upstream propagates cleanly without establishing tunnel.
      const ssrfRes = await sendRawConnect({
        host: gwAddr.host,
        port: gwAddr.port,
        authority: "169.254.169.254:443",
      });
      assert.equal(ssrfRes.statusCode, 403);
      ssrfRes.socket.destroy();

      assert.equal(s1.getObservedRequests(), 3);
    } finally {
      s1.end();
    }

    // Attempt 2 -> session-2 (distinct per-attempt credentials).
    const s2 = gw.beginSession(`http://live-session-2:tok2@127.0.0.1:${upAddr.port}`);
    try {
      const httpRes2 = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: "http://example.com/page-2",
      });
      assert.equal(httpRes2.statusCode, 200);
      assert.equal(s2.getObservedRequests(), 1);
    } finally {
      s2.end();
    }

    assert.deepEqual(seenHttpAuths, [
      `Basic ${Buffer.from("live-session-1:tok1").toString("base64")}`,
      `Basic ${Buffer.from("live-session-2:tok2").toString("base64")}`,
    ]);
    assert.deepEqual(seenConnectTargets, ["example.com:443", "169.254.169.254:443"]);
    assert.equal(
      seenConnectAuths[0],
      `Basic ${Buffer.from("live-session-1:tok1").toString("base64")}`,
    );

    // After attempt 2 ends, gateway returns to fail-closed 403.
    const postIdle = await sendProxyHttpGet({
      proxyHost: gwAddr.host,
      proxyPort: gwAddr.port,
      targetUrl: "http://example.com/after",
    });
    assert.equal(postIdle.statusCode, 403);
  } finally {
    await gw.close();
    await closeServer(upstreamProxy);
  }
});

test("createFirecrawlScrapeFn enforces per-attempt gateway egress and fails closed on bypass", async () => {
  const upstreamTokensSeen = [];
  const upstreamProxy = http.createServer((req, res) => {
    upstreamTokensSeen.push(req.headers["proxy-authorization"] || "");
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><head><title>Proxied Origin</title></head><body>OK</body></html>");
  });
  const upAddr = await listenServer(upstreamProxy);

  const gw = createFirecrawlProxyGateway({ bindAddr: "127.0.0.1:0" });
  const gwAddr = await gw.start();

  const receivedBodies = [];
  let simulateBypass = false;

  // Fake Firecrawl API that either sends egress through gwAddr (normal) or skips it (bypass).
  const fakeFirecrawlFetch = async (_url, opts) => {
    const body = JSON.parse(opts.body);
    receivedBodies.push(body);
    if (!simulateBypass) {
      const egress = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: body.url,
      });
      assert.equal(egress.statusCode, 200);
    }
    return {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          success: true,
          data: {
            html: "<html><head><title>Proxied Origin</title></head><body>Hello world</body></html>",
            metadata: {
              statusCode: 200,
              sourceURL: body.url,
              title: "Proxied Origin",
              "content-type": "text/html; charset=utf-8",
            },
          },
        }),
    };
  };

  try {
    const scrape = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      proxyEnforcedGatewayUrl: "",
      proxyGateway: gw,
      fetchImpl: fakeFirecrawlFetch,
    });

    // 1. Valid proxied scrape traverses per-attempt gateway -> succeeds with maxAge: 0.
    const res1 = await scrape({
      url: "http://example.com/item-1",
      proxy_url: `http://user-session-a:secretA@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(res1.http_status, 200);
    assert.equal(res1.error_kind ?? "", "");
    assert.equal(res1.title, "Proxied Origin");
    assert.equal(receivedBodies[0].maxAge, 0);

    // 2. Second proxied scrape gets isolated session-b credentials.
    const res2 = await scrape({
      url: "http://example.com/item-2",
      proxy_url: `http://user-session-b:secretB@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(res2.http_status, 200);
    assert.deepEqual(upstreamTokensSeen, [
      `Basic ${Buffer.from("user-session-a:secretA").toString("base64")}`,
      `Basic ${Buffer.from("user-session-b:secretB").toString("base64")}`,
    ]);

    // 3. Bypass attempt (Firecrawl returns success with 0 gateway hits) -> MUST fail closed!
    simulateBypass = true;
    const bypassRes = await scrape({
      url: "http://example.com/cached-bypass",
      proxy_url: `http://user-session-c:secretC@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(bypassRes.http_status, 0);
    assert.equal(bypassRes.error_kind, "proxy_error");
    assert.match(bypassRes.error_message, /without routing egress/i);

    // 4. Malformed proxy URL fails closed with zero Firecrawl calls and scrubs credentials.
    const callsBefore = receivedBodies.length;
    const badProxyRes = await scrape({
      url: "http://example.com/bad-proxy",
      proxy_url: "socks5://leakuser:leakpass@127.0.0.1:1080",
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(receivedBodies.length, callsBefore);
    assert.equal(badProxyRes.http_status, 0);
    assert.equal(badProxyRes.error_kind, "proxy_error");
    assert.doesNotMatch(badProxyRes.error_message, /leakuser|leakpass/);
  } finally {
    await gw.close();
    await closeServer(upstreamProxy);
  }
});
