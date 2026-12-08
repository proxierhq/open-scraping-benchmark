import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { createAdapterServer } from "../_shared/node_runtime.mjs";
import { createFirecrawlScrapeFn, createFirecrawlVersionResolver } from "./app.mjs";
import {
  createFirecrawlProxyGateway,
  parseUpstreamProxy,
  sanitizeConnectAuthority,
} from "./proxy_gateway.mjs";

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
        const m = firstLine.match(/^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/);
        const statusCode = m ? Number.parseInt(m[1], 10) : 0;
        const reasonPhrase = m && m[2] ? m[2].trim() : "";
        const remainder = buf.subarray(idx + 4);
        resolve({ statusCode, reasonPhrase, headers, remainder, socket: sock });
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
        agent: false,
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

function generateSelfSignedCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fc-tls-test-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=127.0.0.1",
    "-addext",
    "subjectAltName=IP:127.0.0.1",
  ], { stdio: "ignore" });
  const key = fs.readFileSync(keyPath);
  const cert = fs.readFileSync(certPath);
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

test("parseUpstreamProxy handles IPv6 unbracketed dialHost and validates schemes", () => {
  const parsed = parseUpstreamProxy("http://live-session-abc:top%3Asecret@127.0.0.1:8081");
  assert.equal(parsed.protocol, "http:");
  assert.equal(parsed.dialHost, "127.0.0.1");
  assert.equal(parsed.port, 8081);
  assert.equal(
    parsed.basicAuthHeader,
    `Basic ${Buffer.from("live-session-abc:top:secret").toString("base64")}`,
  );

  const v6 = parseUpstreamProxy("https://user:pass@[::1]:8443");
  assert.equal(v6.protocol, "https:");
  assert.equal(v6.hostname, "[::1]");
  assert.equal(v6.dialHost, "::1");
  assert.equal(v6.port, 8443);

  assert.throws(() => parseUpstreamProxy(""), /required/);
  assert.throws(() => parseUpstreamProxy("socks5://127.0.0.1:1080"), /unsupported/);
  assert.throws(() => parseUpstreamProxy("not-a-url"), /invalid/);
});

test("sanitizeConnectAuthority strictly rejects malformed ports and invalid IPv6 hosts", () => {
  assert.equal(sanitizeConnectAuthority("example.com:443"), "example.com:443");
  assert.equal(sanitizeConnectAuthority("[2001:db8::1]:443"), "[2001:db8::1]:443");
  assert.equal(sanitizeConnectAuthority("example.com:443junk"), null);
  assert.equal(sanitizeConnectAuthority("example.com:+443"), null);
  assert.equal(sanitizeConnectAuthority("example.com:0"), null);
  assert.equal(sanitizeConnectAuthority("example.com:70000"), null);
  assert.equal(sanitizeConnectAuthority("[not-ipv6]:443"), null);
  assert.equal(sanitizeConnectAuthority("[127.0.0.1]:443"), null);
  assert.equal(sanitizeConnectAuthority("user@example.com:443"), null);
  assert.equal(sanitizeConnectAuthority("example.com:443\r\nX-Injected: 1"), null);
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

test("embedded gateway routes HTTP and HTTPS CONNECT, scrubs CONNECT reason phrases, and tears down live tunnels on session.end()", async () => {
  const seenHttpAuths = [];
  const seenConnectAuths = [];
  const seenConnectTargets = [];
  const upstreamOpenSockets = new Set();

  const upstreamProxy = http.createServer((req, res) => {
    seenHttpAuths.push(req.headers["proxy-authorization"] || "");
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(`upstream-ok:${req.url}`);
  });

  upstreamProxy.on("connect", (req, clientSocket, head) => {
    seenConnectAuths.push(req.headers["proxy-authorization"] || "");
    seenConnectTargets.push(req.url);
    upstreamOpenSockets.add(clientSocket);
    clientSocket.on("error", () => {});
    clientSocket.once("close", () => upstreamOpenSockets.delete(clientSocket));
    clientSocket.once("end", () => clientSocket.destroy());
    if (req.url === "169.254.169.254:443") {
      // Upstream emits sensitive text in reason phrase; gateway MUST replace with local "Forbidden".
      clientSocket.end("HTTP/1.1 403 secret-upstream-creds:tok1\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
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
    let liveTunnelSocket = null;
    try {
      const httpRes = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: "http://example.com/page-1",
      });
      assert.equal(httpRes.statusCode, 200);
      assert.equal(httpRes.body, "upstream-ok:http://example.com/page-1");
      assert.equal(httpRes.headers.connection, "close");

      // Tunnel with pre-buffered head bytes; keep it OPEN across session.end() to test live teardown!
      const connRes = await sendRawConnect({
        host: gwAddr.host,
        port: gwAddr.port,
        authority: "example.com:443",
        extraAfterHeaders: "PING-1",
      });
      assert.equal(connRes.statusCode, 200);
      liveTunnelSocket = connRes.socket;
      const echoed = await new Promise((resolve) => {
        if (connRes.remainder.length > 0) {
          resolve(connRes.remainder.toString("utf8"));
          return;
        }
        connRes.socket.once("data", (d) => resolve(d.toString("utf8")));
        connRes.socket.resume();
      });
      assert.equal(echoed, "ECHO:PING-1");

      // SSRF 403 from upstream propagates 403 with local reason phrase (never leaking upstream text)
      // and does NOT increment forwardedRequests!
      const ssrfRes = await sendRawConnect({
        host: gwAddr.host,
        port: gwAddr.port,
        authority: "169.254.169.254:443",
      });
      assert.equal(ssrfRes.statusCode, 403);
      assert.equal(ssrfRes.reasonPhrase, "Forbidden");
      assert.doesNotMatch(ssrfRes.headers, /secret-upstream-creds|tok1/);
      ssrfRes.socket.destroy();

      assert.equal(s1.getObservedRequests(), 3);
      assert.equal(s1.getForwardedRequests(), 2);

      // Tear down session WHILE liveTunnelSocket is still open -> client socket MUST close!
      const closedPromise = new Promise((resolve) => liveTunnelSocket.once("close", resolve));
      s1.end();
      await closedPromise;
    } finally {
      if (liveTunnelSocket && !liveTunnelSocket.destroyed) {
        liveTunnelSocket.destroy();
      }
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
      assert.equal(s2.getForwardedRequests(), 1);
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
    for (const s of upstreamOpenSockets) {
      s.destroy();
    }
    await gw.close();
    await closeServer(upstreamProxy);
  }
});

test("pending CONNECT dials are destroyed immediately on session teardown and respect hard handshake deadline", async () => {
  let stalledSock = null;
  let stalledAcceptedResolve;
  const stalledAccepted = new Promise((r) => {
    stalledAcceptedResolve = r;
  });

  const hangingSockets = new Set();
  // Upstream TCP server that accepts connections and trickles 1 byte slowly without ever sending \r\n\r\n.
  const hangingUpstream = net.createServer((sock) => {
    stalledSock = sock;
    hangingSockets.add(sock);
    sock.on("error", () => {});
    sock.once("close", () => hangingSockets.delete(sock));
    sock.resume();
    stalledAcceptedResolve();
  });
  const hangAddr = await listenServer(hangingUpstream);

  const gw = createFirecrawlProxyGateway({
    bindAddr: "127.0.0.1:0",
    connectTimeoutMs: 150,
  });
  const gwAddr = await gw.start();

  try {
    // 1. Session teardown destroys pending upstream socket immediately.
    const s1 = gw.beginSession(`http://u:p@127.0.0.1:${hangAddr.port}`);
    const clientSock = net.connect({ host: gwAddr.host, port: gwAddr.port }, () => {
      clientSock.write("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
    });
    clientSock.on("error", () => {});
    clientSock.resume();
    await stalledAccepted;

    const upClosed = new Promise((resolve) => stalledSock.once("close", resolve));
    const cliClosed = new Promise((resolve) => clientSock.once("close", resolve));
    s1.end();
    await Promise.all([upClosed, cliClosed]);

    // 2. Client disconnect during pending CONNECT destroys upstream socket promptly
    //    (well before the handshake deadline, independent of session.end()).
    let discSock = null;
    let discResolve;
    const discAccepted = new Promise((r) => {
      discResolve = r;
    });
    hangingUpstream.removeAllListeners("connection");
    hangingUpstream.on("connection", (sock) => {
      discSock = sock;
      hangingSockets.add(sock);
      sock.on("error", () => {});
      sock.once("close", () => hangingSockets.delete(sock));
      sock.resume();
      discResolve();
    });

    const slowGw = createFirecrawlProxyGateway({
      bindAddr: "127.0.0.1:0",
      connectTimeoutMs: 2000,
    });
    const slowAddr = await slowGw.start();
    try {
      const sDisc = slowGw.beginSession(`http://u:p@127.0.0.1:${hangAddr.port}`);
      try {
        const cli = net.connect({ host: slowAddr.host, port: slowAddr.port }, () => {
          cli.write("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
        });
        cli.on("error", () => {});
        await discAccepted;
        const tDisc = Date.now();
        const upClosedOnDisc = new Promise((resolve) => discSock.once("close", resolve));
        cli.end();
        await upClosedOnDisc;
        const discMs = Date.now() - tDisc;
        assert.ok(discMs < 500, `expected upstream socket teardown <500ms on client disconnect, got ${discMs}ms`);
      } finally {
        sDisc.end();
      }
    } finally {
      await slowGw.close();
    }

    // 3. Slow trickle upstream still fails at hard wall-clock deadline (150ms).
    let trickleTimer = null;
    hangingUpstream.removeAllListeners("connection");
    hangingUpstream.on("connection", (sock) => {
      hangingSockets.add(sock);
      sock.on("error", () => {});
      sock.resume();
      trickleTimer = setInterval(() => {
        if (!sock.destroyed) {
          sock.write("X");
        }
      }, 40);
      sock.once("close", () => {
        clearInterval(trickleTimer);
        hangingSockets.delete(sock);
      });
    });

    const s2 = gw.beginSession(`http://u:p@127.0.0.1:${hangAddr.port}`);
    try {
      const start = Date.now();
      const res = await sendRawConnect({
        host: gwAddr.host,
        port: gwAddr.port,
        authority: "example.com:443",
      });
      const elapsed = Date.now() - start;
      assert.equal(res.statusCode, 502);
      assert.ok(elapsed < 1000, `expected hard deadline <1000ms, got ${elapsed}ms`);
      res.socket.destroy();
    } finally {
      s2.end();
      if (trickleTimer) clearInterval(trickleTimer);
    }
  } finally {
    for (const sock of hangingSockets) {
      sock.destroy();
    }
    await gw.close();
    await closeServer(hangingUpstream);
  }
});

test("embedded gateway supports https:// TLS upstream proxy for both HTTP and CONNECT", async () => {
  const { key, cert } = generateSelfSignedCert();
  const tlsUpstream = https.createServer({ key, cert }, (req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end(`tls-http-ok:${req.headers["proxy-authorization"] || ""}`);
  });
  tlsUpstream.on("connect", (req, sock) => {
    sock.on("error", () => {});
    sock.once("end", () => sock.destroy());
    sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    sock.on("data", (d) => sock.write(`TLS-ECHO:${d.toString("utf8")}`));
  });

  const upAddr = await listenServer(tlsUpstream);
  const gw = createFirecrawlProxyGateway({
    bindAddr: "127.0.0.1:0",
    upstreamTlsOptions: { ca: cert, rejectUnauthorized: true },
  });
  const gwAddr = await gw.start();

  try {
    const s = gw.beginSession(`https://tlsuser:tlspass@127.0.0.1:${upAddr.port}`);
    try {
      const httpRes = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: "http://example.com/tls-test",
      });
      assert.equal(httpRes.statusCode, 200);
      assert.equal(
        httpRes.body,
        `tls-http-ok:Basic ${Buffer.from("tlsuser:tlspass").toString("base64")}`,
      );

      const connRes = await sendRawConnect({
        host: gwAddr.host,
        port: gwAddr.port,
        authority: "example.com:443",
        extraAfterHeaders: "HELLO",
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
      assert.equal(echoed, "TLS-ECHO:HELLO");
      connRes.socket.destroy();
    } finally {
      s.end();
    }
  } finally {
    await gw.close();
    await closeServer(tlsUpstream);
  }
});

test("createFirecrawlScrapeFn enforces forwarded egress, rejects SSRF-denied-only success, and drains on abort", async () => {
  const upstreamTokensSeen = [];
  const upstreamProxy = http.createServer((req, res) => {
    upstreamTokensSeen.push(req.headers["proxy-authorization"] || "");
    if (req.url === "http://169.254.169.254/latest/meta-data/") {
      res.writeHead(403, {
        "Content-Type": "text/plain",
        "X-Proxier-SSRF-Blocked": "true",
      });
      res.end("destination blocked by SSRF policy\n");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><head><title>Proxied Origin</title></head><body>OK</body></html>");
  });
  upstreamProxy.on("connect", (req, sock) => {
    sock.on("error", () => {});
    sock.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
  });
  const upAddr = await listenServer(upstreamProxy);

  const gw = createFirecrawlProxyGateway({ bindAddr: "127.0.0.1:0" });
  const gwAddr = await gw.start();

  const receivedBodies = [];
  let mode = "normal";

  const fakeFirecrawlFetch = async (_url, opts) => {
    const body = JSON.parse(opts.body);
    receivedBodies.push(body);
    if (mode === "normal") {
      const egress = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: body.url,
      });
      assert.equal(egress.statusCode, 200);
    } else if (mode === "denied-only") {
      // Simulate Firecrawl hitting an upstream-denied 403 CONNECT then still returning a cached/stale success.
      const denied = await sendRawConnect({
        host: gwAddr.host,
        port: gwAddr.port,
        authority: "169.254.169.254:443",
      });
      assert.equal(denied.statusCode, 403);
      denied.socket.destroy();
    } else if (mode === "http-ssrf-denied-only") {
      // Simulate plain HTTP SSRF 403 marked with X-Proxier-SSRF-Blocked: true.
      const denied = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: "http://169.254.169.254/latest/meta-data/",
      });
      assert.equal(denied.statusCode, 403);
    } else if (mode === "complete-with-straggler") {
      const egress = await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: body.url,
      });
      assert.equal(egress.statusCode, 200);
      // Late teardown beacon arrives 30ms after res.json() returns.
      setTimeout(() => {
        sendProxyHttpGet({
          proxyHost: gwAddr.host,
          proxyPort: gwAddr.port,
          targetUrl: "http://example.com/teardown-beacon",
        }).catch(() => {});
      }, 30);
    } else if (mode === "abort-with-straggler") {
      // Firecrawl returns 500 while a late Playwright request arrives 40ms later.
      setTimeout(() => {
        sendProxyHttpGet({
          proxyHost: gwAddr.host,
          proxyPort: gwAddr.port,
          targetUrl: "http://example.com/late-straggler",
        }).catch(() => {});
      }, 40);
      return {
        ok: false,
        status: 500,
        text: async () => JSON.stringify({ success: false, error: "sidecar aborted" }),
      };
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
      postCompleteQuietMs: 60,
      abortDrainQuietMs: 120,
      abortDrainMaxWaitMs: 600,
    });

    // 1. Valid proxied scrape traverses per-attempt gateway via /v2/scrape (without deprecated maxAge).
    const res1 = await scrape({
      url: "http://example.com/item-1",
      proxy_url: `http://user-session-a:secretA@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(res1.http_status, 200);
    assert.equal(res1.error_kind ?? "", "");
    assert.equal("maxAge" in receivedBodies[0], false);

    // 2. Denied-only CONNECT (403) MUST NOT satisfy forwarded egress check -> fails closed!
    mode = "denied-only";
    const deniedRes = await scrape({
      url: "http://example.com/denied-only",
      proxy_url: `http://user-session-b:secretB@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(deniedRes.http_status, 0);
    assert.equal(deniedRes.error_kind, "proxy_error");

    // 2b. Plain HTTP SSRF-denied 403 (X-Proxier-SSRF-Blocked: true) MUST ALSO fail closed!
    mode = "http-ssrf-denied-only";
    const httpDeniedRes = await scrape({
      url: "http://169.254.169.254/latest/meta-data/",
      proxy_url: `http://user-session-b2:secretB2@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(httpDeniedRes.http_status, 0);
    assert.equal(httpDeniedRes.error_kind, "proxy_error");

    // 2c. Even on HTTP 200 completion, post-complete quiet drain rejects late teardown beacon!
    mode = "complete-with-straggler";
    const tComplete = Date.now();
    const stragglerOk = await scrape({
      url: "http://example.com/item-with-beacon",
      proxy_url: `http://user-session-b3:secretB3@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    const completeDrainElapsed = Date.now() - tComplete;
    assert.equal(stragglerOk.http_status, 200);
    assert.ok(completeDrainElapsed >= 80, `expected post-complete quiet drain >=80ms, got ${completeDrainElapsed}ms`);

    // 3. Bypass (zero gateway hits) -> fails closed!
    mode = "bypass";
    const bypassRes = await scrape({
      url: "http://example.com/cached-bypass",
      proxy_url: `http://user-session-c:secretC@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(bypassRes.http_status, 0);
    assert.equal(bypassRes.error_kind, "proxy_error");

    // 4. Aborted/errored scrape drains straggler against closed 403 gateway before returning!
    mode = "abort-with-straggler";
    const t0 = Date.now();
    const errRes = await scrape({
      url: "http://example.com/aborted",
      proxy_url: `http://user-session-d:secretD@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    const drainElapsed = Date.now() - t0;
    assert.equal(errRes.error_kind, "scrape_error");
    assert.ok(drainElapsed >= 140, `expected quiet drain after late straggler (>=140ms), got ${drainElapsed}ms`);
    // Straggler NEVER reached upstreamProxy (only session-a, session-b2's SSRF check, and session-b3's scrape reached upstream HTTP).
    assert.deepEqual(upstreamTokensSeen, [
      `Basic ${Buffer.from("user-session-a:secretA").toString("base64")}`,
      `Basic ${Buffer.from("user-session-b2:secretB2").toString("base64")}`,
      `Basic ${Buffer.from("user-session-b3:secretB3").toString("base64")}`,
    ]);

    // 5. Malformed proxy URL fails closed with zero Firecrawl calls and scrubs credentials.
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

test("allowedUpstreamHosts restricts upstream proxy host to pinned go-engine", async () => {
  const gw = createFirecrawlProxyGateway({
    bindAddr: "127.0.0.1:0",
    allowedUpstreamHosts: "go-engine,172.28.1.2",
  });
  await gw.start();
  try {
    assert.throws(
      () => gw.beginSession("http://u:p@evil-proxy.example:8080"),
      /FIRECRAWL_ALLOWED_UPSTREAM_HOSTS/,
    );
    const s = gw.beginSession("http://u:p@go-engine:8081");
    s.end();
  } finally {
    await gw.close();
  }
});

test("playwright cleanup barrier blocks next proxy session until prior context teardown completes and fails closed on barrier error", async () => {
  const upstreamAuths = [];
  const upstreamProxy = http.createServer((req, res) => {
    upstreamAuths.push({ url: req.url, auth: req.headers["proxy-authorization"] || "" });
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end("<html><title>OK</title><body>ok</body></html>");
  });
  const upAddr = await listenServer(upstreamProxy);
  const gw = createFirecrawlProxyGateway({ bindAddr: "127.0.0.1:0" });
  const gwAddr = await gw.start();

  // Simulate Firecrawl Playwright with MAX_CONCURRENT_PAGES=1 where attempt A
  // returns res.json() first and then finishes closing its context 120ms later
  // (firing a delayed request at 80ms before releasing the semaphore).
  let semaphoreLocked = false;
  let releaseWaiters = [];
  const acquireSem = () =>
    semaphoreLocked
      ? new Promise((resolve) => releaseWaiters.push(resolve))
      : ((semaphoreLocked = true), Promise.resolve());
  const releaseSem = () => {
    const next = releaseWaiters.shift();
    if (next) {
      next();
    } else {
      semaphoreLocked = false;
    }
  };

  let barrierMode = "ok";
  let barrierCalls = 0;

  const fakeFetch = async (url, opts) => {
    const body = JSON.parse(opts.body);
    if (String(url) === "http://firecrawl-playwright:3000/scrape") {
      barrierCalls += 1;
      if (barrierMode === "throw") {
        throw new Error("playwright wedged");
      }
      if (barrierMode === "404") {
        return { ok: false, status: 404, text: async () => "Not Found" };
      }
      if (barrierMode === "stalled-body") {
        return {
          ok: true,
          status: 200,
          text: async () => {
            throw new Error("body read aborted");
          },
        };
      }
      await acquireSem();
      try {
        // Barrier hits the closed (403) gateway immediately.
        const r = await sendProxyHttpGet({
          proxyHost: gwAddr.host,
          proxyPort: gwAddr.port,
          targetUrl: body.url,
        });
        assert.equal(r.statusCode, 403);
        return {
          ok: false,
          status: 500,
          text: async () => JSON.stringify({ error: "An error occurred while fetching the page." }),
        };
      } finally {
        releaseSem();
      }
    }

    // Normal /v1/scrape call: acquire semaphore, make proxied request, then return
    // response BEFORE closing context (delayed teardown fires at 80ms, releases at 120ms).
    await acquireSem();
    await sendProxyHttpGet({
      proxyHost: gwAddr.host,
      proxyPort: gwAddr.port,
      targetUrl: body.url,
    });
    setTimeout(async () => {
      // Delayed teardown request from attempt A MUST hit closed 403 gateway, NEVER attempt B!
      await sendProxyHttpGet({
        proxyHost: gwAddr.host,
        proxyPort: gwAddr.port,
        targetUrl: `${body.url}-delayed-teardown`,
      }).catch(() => {});
      setTimeout(() => releaseSem(), 40);
    }, 80);

    return {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          success: true,
          data: {
            html: "<html><title>OK</title><body>ok</body></html>",
            metadata: { statusCode: 200, sourceURL: body.url, title: "OK" },
          },
        }),
    };
  };

  try {
    const scrape = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      playwrightCleanupUrl: "http://firecrawl-playwright:3000/scrape",
      proxyEnforcedGatewayUrl: "",
      proxyGateway: gw,
      fetchImpl: fakeFetch,
      postCompleteQuietMs: 0,
      abortDrainQuietMs: 0,
    });

    // Attempt A finishes; barrier waits for Attempt A's 80ms delayed teardown + 120ms semaphore release!
    const resA = await scrape({
      url: "http://example.com/attempt-a",
      proxy_url: `http://sess-a:pa@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(resA.http_status, 200);
    assert.equal(barrierCalls, 1);

    // Attempt B opens its session ONLY after Attempt A's context is confirmed closed.
    const resB = await scrape({
      url: "http://example.com/attempt-b",
      proxy_url: `http://sess-b:pb@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(resB.http_status, 200);
    assert.equal(barrierCalls, 2);

    // Delayed teardown request NEVER reached upstreamProxy with Attempt B's credentials!
    assert.deepEqual(
      upstreamAuths.map((x) => x.url),
      ["http://example.com/attempt-a", "http://example.com/attempt-b"],
    );

    // If barrier fails with 404, stalled 200 body, or network throw, next attempt MUST fail closed!
    barrierMode = "404";
    await scrape({
      url: "http://example.com/attempt-c",
      proxy_url: `http://sess-c:pc@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    const resD404 = await scrape({
      url: "http://example.com/attempt-d-404",
      proxy_url: `http://sess-d1:pd1@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(resD404.http_status, 0);
    assert.equal(resD404.error_kind, "proxy_error");

    barrierMode = "stalled-body";
    const resDStall = await scrape({
      url: "http://example.com/attempt-d-stall",
      proxy_url: `http://sess-d2:pd2@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(resDStall.http_status, 0);
    assert.equal(resDStall.error_kind, "proxy_error");

    barrierMode = "throw";
    const resDThrow = await scrape({
      url: "http://example.com/attempt-d-throw",
      proxy_url: `http://sess-d3:pd3@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    assert.equal(resDThrow.http_status, 0);
    assert.equal(resDThrow.error_kind, "proxy_error");
    assert.match(resDThrow.error_message, /cleanup is confirmed/i);
  } finally {
    await gw.close();
    await closeServer(upstreamProxy);
  }
});

test("rejected barrier HTTP 404 with stalled body aborts and closes response stream promptly", async () => {
  const upstreamProxy = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  const upAddr = await listenServer(upstreamProxy);

  const gw = createFirecrawlProxyGateway({ bindHost: "127.0.0.1", port: 0 });
  const gwAddr = await gw.start();

  let openBarrierStreams = 0;
  let totalBarrierRequests = 0;
  const stalledBarrierServer = http.createServer((req, res) => {
    totalBarrierRequests += 1;
    openBarrierStreams += 1;
    let closed = false;
    const markClosed = () => {
      if (!closed) {
        closed = true;
        openBarrierStreams -= 1;
      }
    };
    res.on("close", markClosed);
    req.socket.on("close", markClosed);
    // Send 404 headers and intentionally stall the body forever.
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.flushHeaders();
  });
  const barrierAddr = await listenServer(stalledBarrierServer);

  const hybridFetch = async (url, opts) => {
    if (String(url).startsWith(`http://127.0.0.1:${barrierAddr.port}`)) {
      return globalThis.fetch(url, opts);
    }
    const body = JSON.parse(opts.body);
    await sendProxyHttpGet({
      proxyHost: gwAddr.host,
      proxyPort: gwAddr.port,
      targetUrl: body.url,
    });
    return {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          success: true,
          data: {
            html: "<html><title>OK</title><body>ok</body></html>",
            metadata: { statusCode: 200, sourceURL: body.url, title: "OK" },
          },
        }),
    };
  };

  try {
    const scrape = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      playwrightCleanupUrl: `http://127.0.0.1:${barrierAddr.port}/scrape`,
      proxyEnforcedGatewayUrl: "",
      proxyGateway: gw,
      fetchImpl: hybridFetch,
      postCompleteQuietMs: 0,
      abortDrainQuietMs: 0,
      cleanupBarrierTimeoutMs: 150,
    });

    // First attempt triggers barrier -> gets stalled 404 -> marks dirty.
    await scrape({
      url: "http://example.com/stall-1",
      proxy_url: `http://s1:p1@127.0.0.1:${upAddr.port}`,
      timeout_ms: 5000,
      capture_screenshot: false,
    });
    // Next 3 attempts retry the barrier before opening a new session and fail closed.
    for (let i = 2; i <= 4; i += 1) {
      const r = await scrape({
        url: `http://example.com/stall-${i}`,
        proxy_url: `http://s${i}:p${i}@127.0.0.1:${upAddr.port}`,
        timeout_ms: 5000,
        capture_screenshot: false,
      });
      assert.equal(r.http_status, 0);
      assert.equal(r.error_kind, "proxy_error");
    }

    assert.equal(totalBarrierRequests, 4);

    // Wait briefly for TCP FIN/RST delivery; all 4 rejected streams must be closed.
    const deadline = Date.now() + 500;
    while (openBarrierStreams > 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    assert.equal(openBarrierStreams, 0);
  } finally {
    await gw.close();
    await closeServer(stalledBarrierServer);
    await closeServer(upstreamProxy);
  }
});

test("createFirecrawlVersionResolver queries running API sidecar dynamically and omits version when API is down", async () => {
  let mode = "default";
  const fakeApi = http.createServer((req, res) => {
    if (mode === "header") {
      res.writeHead(200, { "Content-Type": "application/json", "X-Firecrawl-Version": "v2.9.1" });
      res.end(JSON.stringify({ message: "Firecrawl API", version: "1.0.0" }));
      return;
    }
    if (mode === "json-version") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ message: "Firecrawl API", version: "v2.9.2" }));
      return;
    }
    if (mode === "down") {
      res.writeHead(503, { "Content-Type": "text/plain" });
      res.end("service unavailable");
      return;
    }
    // Upstream Firecrawl default root response (or placeholder 1.0.0) -> uses Compose runtime env.
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ message: "Firecrawl API", version: "1.0.0" }));
  });
  const apiAddr = await listenServer(fakeApi);

  const adapterSrv = createAdapterServer({
    adapterSlug: "firecrawl",
    scrapeFn: async () => ({ http_status: 200 }),
    toolVersion: createFirecrawlVersionResolver({
      apiUrl: apiAddr.url,
      fallbackVersion: "v2.8.0",
      timeoutMs: 1000,
    }),
  });
  const adapterAddr = await listenServer(adapterSrv);

  try {
    // 1. Live API 200 with placeholder/no release version -> uses runtime Compose env ("2.8.0").
    const r1 = await (await fetch(`${adapterAddr.url}/healthz`)).json();
    assert.equal(r1.tool_version, "2.8.0");

    // 2. Live API upgraded and emits X-Firecrawl-Version header -> reflects immediately without bridge rebuild.
    mode = "header";
    const r2 = await (await fetch(`${adapterAddr.url}/healthz`)).json();
    assert.equal(r2.tool_version, "2.9.1");

    // 3. Live API returns explicit JSON version -> reflects immediately.
    mode = "json-version";
    const r3 = await (await fetch(`${adapterAddr.url}/healthz`)).json();
    assert.equal(r3.tool_version, "2.9.2");

    // 4. Live API down (503) -> omits tool_version rather than reporting stale value.
    mode = "down";
    const r4 = await (await fetch(`${adapterAddr.url}/healthz`)).json();
    assert.equal("tool_version" in r4, false);
  } finally {
    await closeServer(adapterSrv);
    await closeServer(fakeApi);
  }
});

test("firecrawl retries with html-only when self-hosted engine selection returns Engines tried: [] for screenshot format", async () => {
  const upstreamProxy = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  const upAddr = await listenServer(upstreamProxy);

  const gw = createFirecrawlProxyGateway({ bindHost: "127.0.0.1", port: 0 });
  const gwAddr = await gw.start();

  const seenBodies = [];
  const fakeFetch = async (_url, opts) => {
    const body = JSON.parse(opts.body);
    seenBodies.push(body);
    if (Array.isArray(body.formats) && body.formats.includes("screenshot")) {
      return {
        ok: false,
        status: 500,
        text: async () =>
          JSON.stringify({
            success: false,
            code: "SCRAPE_ALL_ENGINES_FAILED",
            error: "All scraping engines failed to retrieve content from this URL. Engines tried: [].",
          }),
      };
    }
    await sendProxyHttpGet({
      proxyHost: gwAddr.host,
      proxyPort: gwAddr.port,
      targetUrl: body.url,
    });
    return {
      ok: true,
      status: 200,
      text: async () =>
        JSON.stringify({
          success: true,
          data: {
            html: "<html><title>Wiki</title><body>hello</body></html>",
            metadata: { statusCode: 200, sourceURL: body.url, title: "Wiki" },
          },
        }),
    };
  };

  try {
    const scrape = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      proxyGateway: gw,
      fetchImpl: fakeFetch,
      postCompleteQuietMs: 0,
      abortDrainQuietMs: 0,
    });

    const out = await scrape({
      url: "http://example.com/wiki",
      proxy_url: `http://u1:p1@127.0.0.1:${upAddr.port}`,
      timeout_ms: 10000,
      capture_screenshot: true,
    });

    assert.equal(out.http_status, 200);
    assert.equal(out.title, "Wiki");
    assert.equal(out.error_kind, undefined);
    assert.equal(seenBodies.length, 2);
    assert.deepEqual(seenBodies[0].formats, ["html", "screenshot"]);
    assert.deepEqual(seenBodies[1].formats, ["html"]);

    // When an engine was actually tried and failed, do NOT retry.
    const seenFailed = [];
    const scrapeNoRetry = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      proxyGateway: gw,
      fetchImpl: async (_url, opts) => {
        const body = JSON.parse(opts.body);
        seenFailed.push(body);
        await sendProxyHttpGet({
          proxyHost: gwAddr.host,
          proxyPort: gwAddr.port,
          targetUrl: body.url,
        });
        return {
          ok: false,
          status: 500,
          text: async () =>
            JSON.stringify({
              success: false,
              code: "SCRAPE_ALL_ENGINES_FAILED",
              error:
                "All scraping engines failed to retrieve content from this URL. Engines tried: [playwright].",
            }),
        };
      },
      postCompleteQuietMs: 0,
      abortDrainQuietMs: 0,
    });

    const outFail = await scrapeNoRetry({
      url: "http://example.com/blocked",
      proxy_url: `http://u2:p2@127.0.0.1:${upAddr.port}`,
      timeout_ms: 10000,
      capture_screenshot: true,
    });
    assert.equal(outFail.error_kind, "scrape_error");
    assert.equal(seenFailed.length, 1);

    // Even a 400/screenshot error must NOT retry once a proxied request was forwarded.
    const seenAfterEgress = [];
    const scrapeNoRetryOn400AfterEgress = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      proxyGateway: gw,
      fetchImpl: async (_url, opts) => {
        const body = JSON.parse(opts.body);
        seenAfterEgress.push(body);
        await sendProxyHttpGet({
          proxyHost: gwAddr.host,
          proxyPort: gwAddr.port,
          targetUrl: body.url,
        });
        return {
          ok: false,
          status: 400,
          text: async () => JSON.stringify({ success: false, error: "screenshot capture failed" }),
        };
      },
      postCompleteQuietMs: 0,
      abortDrainQuietMs: 0,
    });
    const out400 = await scrapeNoRetryOn400AfterEgress({
      url: "http://example.com/after-egress",
      proxy_url: `http://u3:p3@127.0.0.1:${upAddr.port}`,
      timeout_ms: 10000,
      capture_screenshot: true,
    });
    assert.equal(out400.error_kind, "scrape_error");
    assert.equal(seenAfterEgress.length, 1);

    // External gateway without egress count must NOT assume zero egress on proxied retry.
    const seenExternal = [];
    const scrapeExternal = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      proxyEnforcedGatewayUrl: "http://external-gateway:8091",
      fetchImpl: async (_url, opts) => {
        seenExternal.push(JSON.parse(opts.body));
        return {
          ok: false,
          status: 500,
          text: async () =>
            JSON.stringify({
              success: false,
              code: "SCRAPE_ALL_ENGINES_FAILED",
              error: "All scraping engines failed to retrieve content from this URL. Engines tried: [].",
            }),
        };
      },
    });
    const outExt = await scrapeExternal({
      url: "http://example.com/ext",
      proxy_url: `http://u4:p4@127.0.0.1:${upAddr.port}`,
      timeout_ms: 10000,
      capture_screenshot: true,
    });
    assert.equal(outExt.error_kind, "scrape_error");
    assert.equal(seenExternal.length, 1);

    // Non-500 or wrong error code with "Engines tried: []" must NOT trigger fallback.
    const seenWrongCode = [];
    const scrapeWrongCode = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      proxyGateway: gw,
      fetchImpl: async (_url, opts) => {
        seenWrongCode.push(JSON.parse(opts.body));
        return {
          ok: false,
          status: 503,
          text: async () =>
            JSON.stringify({
              success: false,
              code: "SERVICE_UNAVAILABLE",
              error: "Engines tried: [].",
            }),
        };
      },
      postCompleteQuietMs: 0,
      abortDrainQuietMs: 0,
    });
    const outWrong = await scrapeWrongCode({
      url: "http://example.com/wrong-code",
      proxy_url: `http://u5:p5@127.0.0.1:${upAddr.port}`,
      timeout_ms: 10000,
      capture_screenshot: true,
    });
    assert.equal(outWrong.error_kind, "scrape_error");
    assert.equal(seenWrongCode.length, 1);

    // Exhausted scrape budget must skip retry rather than extending deadline.
    const seenExpired = [];
    const scrapeExpired = createFirecrawlScrapeFn({
      apiUrl: "http://firecrawl-api:3002",
      proxyGateway: gw,
      fetchImpl: async (_url, opts) => {
        seenExpired.push(JSON.parse(opts.body));
        await new Promise((resolve) => setTimeout(resolve, 60));
        return {
          ok: false,
          status: 500,
          text: async () =>
            JSON.stringify({
              success: false,
              code: "SCRAPE_ALL_ENGINES_FAILED",
              error: "All scraping engines failed to retrieve content from this URL. Engines tried: [].",
            }),
        };
      },
      postCompleteQuietMs: 0,
      abortDrainQuietMs: 0,
    });
    const outExpired = await scrapeExpired({
      url: "http://example.com/expired",
      proxy_url: `http://u6:p6@127.0.0.1:${upAddr.port}`,
      timeout_ms: 40,
      capture_screenshot: true,
    });
    assert.equal(outExpired.error_kind, "scrape_error");
    assert.equal(seenExpired.length, 1);

    // HTTP 503 from upstream leaves forwardedRequests at 0, so observedRequests > 0 must block retry.
    let upstream503Hits = 0;
    const upstream503 = http.createServer((_req, res) => {
      upstream503Hits += 1;
      res.writeHead(503, { "Content-Type": "text/plain" });
      res.end("service unavailable");
    });
    const up503Addr = await listenServer(upstream503);
    try {
      const seen503 = [];
      const scrape503 = createFirecrawlScrapeFn({
        apiUrl: "http://firecrawl-api:3002",
        proxyGateway: gw,
        fetchImpl: async (_url, opts) => {
          const body = JSON.parse(opts.body);
          seen503.push(body);
          await sendProxyHttpGet({
            proxyHost: gwAddr.host,
            proxyPort: gwAddr.port,
            targetUrl: body.url,
          });
          return {
            ok: false,
            status: 500,
            text: async () =>
              JSON.stringify({
                success: false,
                code: "SCRAPE_ALL_ENGINES_FAILED",
                error: "All scraping engines failed to retrieve content from this URL. Engines tried: [].",
              }),
          };
        },
        postCompleteQuietMs: 0,
        abortDrainQuietMs: 0,
      });
      const out503 = await scrape503({
        url: "http://example.com/upstream-503",
        proxy_url: `http://u7:p7@127.0.0.1:${up503Addr.port}`,
        timeout_ms: 10000,
        capture_screenshot: true,
      });
      assert.equal(out503.error_kind, "scrape_error");
      assert.equal(seen503.length, 1);
      assert.equal(upstream503Hits, 1);
    } finally {
      await closeServer(upstream503);
    }
  } finally {
    await gw.close();
    await closeServer(upstreamProxy);
  }
});
