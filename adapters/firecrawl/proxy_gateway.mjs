/**
 * Per-attempt HTTP/HTTPS CONNECT forward proxy gateway for self-hosted Firecrawl.
 *
 * Self-hosted Firecrawl v2.8.0 configures proxies statically at container startup
 * via PROXY_SERVER on both `firecrawl-api` (undici ProxyAgent) and
 * `firecrawl-playwright` (Playwright browser context proxy). This embedded
 * gateway runs inside `adapter-firecrawl` (strict concurrency = 1) and bridges
 * every Firecrawl outbound request/CONNECT tunnel to the active attempt's
 * ephemeral upstream proxy URL (e.g., go-engine's SSRF-enforcing egressproxy
 * backed by a per-attempt residential `-session-{session}` upstream).
 *
 * Security invariants:
 *   - Strictly fail-closed: rejects all traffic with 403 when no proxied attempt
 *     session is active (never dials target origins directly).
 *   - Tracks per-attempt observed request count so `adapter-firecrawl` can fail
 *     closed if Firecrawl somehow returns success without traversing the gateway.
 *   - Tears down any lingering sockets when a session ends so background requests
 *     cannot bleed across attempts.
 *   - Optional constant-time Basic auth token enforcement (`authToken`).
 *   - Never echoes upstream proxy credentials in responses, errors, or logs.
 */

import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { parseBindAddr, scrubProxyCredentials } from "../_shared/node_runtime.mjs";

const DEFAULT_CONNECT_TIMEOUT_MS = 15_000;
const MAX_CONNECT_HEADER_BYTES = 16 * 1024;

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function parseUpstreamProxy(rawUrl) {
  const cleaned = String(rawUrl || "").trim();
  if (!cleaned) {
    throw new Error("upstream proxy URL is required");
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error("invalid upstream proxy URL");
  }
  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== "http:" && protocol !== "https:") {
    throw new Error(`unsupported upstream proxy scheme: ${protocol}`);
  }
  if (!parsed.hostname) {
    throw new Error("upstream proxy URL missing host");
  }
  const port = parsed.port
    ? Number.parseInt(parsed.port, 10)
    : protocol === "https:"
      ? 443
      : 80;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("invalid upstream proxy port");
  }
  let basicAuthHeader = "";
  if (parsed.username || parsed.password) {
    const user = safeDecode(parsed.username);
    const pass = safeDecode(parsed.password);
    basicAuthHeader = `Basic ${Buffer.from(`${user}:${pass}`, "utf8").toString("base64")}`;
  }
  return {
    raw: cleaned,
    protocol,
    hostname: parsed.hostname,
    port,
    basicAuthHeader,
  };
}

function sha256(str) {
  return crypto.createHash("sha256").update(String(str), "utf8").digest();
}

function isValidGatewayAuth(proxyAuthHeader, expectedToken) {
  if (!expectedToken) {
    return true;
  }
  const raw = String(proxyAuthHeader || "").trim();
  if (!raw) {
    return false;
  }
  const spaceIdx = raw.indexOf(" ");
  if (spaceIdx === -1) {
    return false;
  }
  const scheme = raw.slice(0, spaceIdx).trim().toLowerCase();
  if (scheme !== "basic") {
    return false;
  }
  let decoded;
  try {
    decoded = Buffer.from(raw.slice(spaceIdx + 1).trim(), "base64").toString("utf8");
  } catch {
    return false;
  }
  const colonIdx = decoded.indexOf(":");
  if (colonIdx === -1) {
    return false;
  }
  const user = decoded.slice(0, colonIdx);
  const pass = decoded.slice(colonIdx + 1);
  const expectedHash = sha256(expectedToken);
  const passMatch = pass.length > 0 && crypto.timingSafeEqual(sha256(pass), expectedHash);
  const userMatch = user.length > 0 && crypto.timingSafeEqual(sha256(user), expectedHash);
  return passMatch || userMatch;
}

function sanitizeConnectAuthority(rawAuthority) {
  const auth = String(rawAuthority || "").trim();
  if (!auth || /[\r\n\s]/.test(auth)) {
    return null;
  }
  // Support IPv6 `[addr]:port` and `host:port`.
  if (auth.startsWith("[")) {
    const endBracket = auth.indexOf("]");
    if (endBracket === -1 || auth[endBracket + 1] !== ":") {
      return null;
    }
    const host = auth.slice(1, endBracket);
    const port = Number.parseInt(auth.slice(endBracket + 2), 10);
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    return `[${host}]:${port}`;
  }
  const sep = auth.lastIndexOf(":");
  if (sep <= 0) {
    return null;
  }
  const host = auth.slice(0, sep);
  const port = Number.parseInt(auth.slice(sep + 1), 10);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }
  return `${host}:${port}`;
}

function stripHopByHopHeaders(headers) {
  const out = {};
  const connectionTokens = new Set();
  const rawConn = headers.connection || headers.Connection;
  if (rawConn) {
    const connStr = Array.isArray(rawConn) ? rawConn.join(",") : String(rawConn);
    for (const part of connStr.split(",")) {
      const tok = part.trim().toLowerCase();
      if (tok) {
        connectionTokens.add(tok);
      }
    }
  }
  for (const [key, val] of Object.entries(headers)) {
    if (val === undefined) {
      continue;
    }
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || connectionTokens.has(lower)) {
      continue;
    }
    out[key] = val;
  }
  return out;
}

function writeSocketHttpError(socket, statusCode, statusText) {
  if (!socket.destroyed && socket.writable) {
    socket.end(`HTTP/1.1 ${statusCode} ${statusText}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  } else if (!socket.destroyed) {
    socket.destroy();
  }
}

function connectViaUpstreamProxy({ upstream, authority, timeoutMs }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finishErr = (err, sock) => {
      if (settled) {
        return;
      }
      settled = true;
      if (sock && !sock.destroyed) {
        sock.destroy();
      }
      reject(err);
    };

    const socket = upstream.protocol === "https:"
      ? tls.connect({
          host: upstream.hostname,
          port: upstream.port,
          servername: upstream.hostname,
        })
      : net.connect({
          host: upstream.hostname,
          port: upstream.port,
        });

    socket.setTimeout(timeoutMs, () => {
      finishErr(new Error("upstream proxy CONNECT timed out"), socket);
    });

    socket.on("error", (err) => {
      finishErr(err, socket);
    });

    const onConnected = () => {
      let reqStr = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
      if (upstream.basicAuthHeader) {
        reqStr += `Proxy-Authorization: ${upstream.basicAuthHeader}\r\n`;
      }
      reqStr += "\r\n";
      socket.write(reqStr);
    };

    if (upstream.protocol === "https:") {
      socket.once("secureConnect", onConnected);
    } else {
      socket.once("connect", onConnected);
    }

    let headerBuf = Buffer.alloc(0);
    const onData = (chunk) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const headerEnd = headerBuf.indexOf("\r\n\r\n");
      if (headerEnd === -1) {
        if (headerBuf.length > MAX_CONNECT_HEADER_BYTES) {
          finishErr(new Error("upstream proxy CONNECT response headers too large"), socket);
        }
        return;
      }

      socket.pause();
      socket.off("data", onData);
      socket.setTimeout(0);

      const headerText = headerBuf.subarray(0, headerEnd).toString("latin1");
      const remainder = headerBuf.subarray(headerEnd + 4);
      const firstLine = headerText.split("\r\n", 1)[0] || "";
      const match = firstLine.match(/^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/i);
      if (!match) {
        finishErr(new Error("malformed upstream proxy CONNECT response"), socket);
        return;
      }
      const statusCode = Number.parseInt(match[1], 10);
      const statusText = (match[2] || "").trim() || "Upstream Error";

      settled = true;
      resolve({ socket, statusCode, statusText, remainder });
    };

    socket.on("data", onData);
    socket.once("end", () => {
      finishErr(new Error("upstream proxy closed connection during CONNECT"), socket);
    });
  });
}

export function createFirecrawlProxyGateway({
  bindAddr = "127.0.0.1:0",
  authToken = "",
  connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
} = {}) {
  const normalizedToken = String(authToken || "").trim();
  let activeSession = null;
  let sessionSeq = 0;
  let running = false;
  let boundAddress = null;

  const trackSocket = (session, sock) => {
    session.sockets.add(sock);
    const untrack = () => session.sockets.delete(sock);
    sock.once("close", untrack);
  };

  const server = http.createServer((req, res) => {
    if (!isValidGatewayAuth(req.headers["proxy-authorization"], normalizedToken)) {
      res.writeHead(407, {
        "Proxy-Authenticate": 'Basic realm="firecrawl-egress"',
        "Content-Type": "text/plain; charset=utf-8",
        Connection: "close",
      });
      res.end("proxy authentication required\n");
      return;
    }

    const session = activeSession;
    if (!session) {
      res.writeHead(403, {
        "Content-Type": "text/plain; charset=utf-8",
        Connection: "close",
      });
      res.end("firecrawl proxy gateway closed: no active attempt session\n");
      return;
    }

    const rawUrl = String(req.url || "").trim();
    let targetUrl;
    try {
      targetUrl = new URL(rawUrl);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8", Connection: "close" });
      res.end("absolute proxy target URL required\n");
      return;
    }
    if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8", Connection: "close" });
      res.end("unsupported target protocol\n");
      return;
    }

    session.observedRequests += 1;
    if (req.socket) {
      trackSocket(session, req.socket);
    }

    const upstream = session.parsedUpstream;
    const outHeaders = stripHopByHopHeaders(req.headers);
    if (!outHeaders.host && !outHeaders.Host) {
      outHeaders.host = targetUrl.host;
    }
    if (upstream.basicAuthHeader) {
      outHeaders["Proxy-Authorization"] = upstream.basicAuthHeader;
    }

    const transport = upstream.protocol === "https:" ? https : http;
    const upReq = transport.request(
      {
        host: upstream.hostname,
        port: upstream.port,
        servername: upstream.protocol === "https:" ? upstream.hostname : undefined,
        method: req.method,
        path: targetUrl.toString(),
        headers: outHeaders,
        agent: false,
        timeout: connectTimeoutMs,
      },
      (upRes) => {
        const cleanHeaders = stripHopByHopHeaders(upRes.headers);
        cleanHeaders.connection = "close";
        res.writeHead(upRes.statusCode || 502, cleanHeaders);
        upRes.pipe(res);
      },
    );

    upReq.on("socket", (sock) => trackSocket(session, sock));

    upReq.on("timeout", () => {
      upReq.destroy(new Error("upstream proxy request timed out"));
    });

    upReq.on("error", (err) => {
      if (!res.headersSent) {
        const safeMsg = scrubProxyCredentials(err?.message || "upstream proxy error", upstream.raw);
        res.writeHead(502, {
          "Content-Type": "text/plain; charset=utf-8",
          Connection: "close",
        });
        res.end(`upstream proxy request failed: ${safeMsg}\n`);
      } else {
        res.destroy();
      }
    });

    req.on("aborted", () => {
      upReq.destroy();
    });

    req.pipe(upReq);
  });

  server.on("connect", async (req, clientSocket, head) => {
    clientSocket.on("error", () => {});

    if (!isValidGatewayAuth(req.headers["proxy-authorization"], normalizedToken)) {
      if (!clientSocket.destroyed && clientSocket.writable) {
        clientSocket.end(
          'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="firecrawl-egress"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n',
        );
      }
      return;
    }

    const session = activeSession;
    if (!session) {
      writeSocketHttpError(clientSocket, 403, "Forbidden");
      return;
    }

    const authority = sanitizeConnectAuthority(req.url);
    if (!authority) {
      writeSocketHttpError(clientSocket, 400, "Bad Request");
      return;
    }

    session.observedRequests += 1;
    trackSocket(session, clientSocket);

    try {
      const { socket: upSocket, statusCode, statusText, remainder } = await connectViaUpstreamProxy({
        upstream: session.parsedUpstream,
        authority,
        timeoutMs: connectTimeoutMs,
      });

      if (activeSession !== session || clientSocket.destroyed) {
        upSocket.destroy();
        if (!clientSocket.destroyed) {
          writeSocketHttpError(clientSocket, 503, "Service Unavailable");
        }
        return;
      }

      trackSocket(session, upSocket);

      if (statusCode !== 200) {
        upSocket.destroy();
        writeSocketHttpError(clientSocket, statusCode, statusText);
        return;
      }

      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length > 0) {
        upSocket.write(head);
      }
      if (remainder && remainder.length > 0) {
        clientSocket.write(remainder);
      }

      upSocket.on("error", () => {
        if (!clientSocket.destroyed) {
          clientSocket.destroy();
        }
      });
      clientSocket.on("error", () => {
        if (!upSocket.destroyed) {
          upSocket.destroy();
        }
      });

      clientSocket.pipe(upSocket);
      upSocket.pipe(clientSocket);
      upSocket.resume();
      clientSocket.resume();
    } catch {
      writeSocketHttpError(clientSocket, 502, "Bad Gateway");
    }
  });

  server.headersTimeout = 15_000;
  server.requestTimeout = 180_000;

  return {
    server,
    async start() {
      if (running) {
        return boundAddress;
      }
      const { host, port } = parseBindAddr(bindAddr);
      await new Promise((resolve, reject) => {
        const onErr = (err) => {
          server.off("listening", onListen);
          reject(err);
        };
        const onListen = () => {
          server.off("error", onErr);
          resolve();
        };
        server.once("error", onErr);
        server.once("listening", onListen);
        server.listen(port, host);
      });
      const addr = server.address();
      const boundHost = addr.address === "0.0.0.0" || addr.address === "::" ? "127.0.0.1" : addr.address;
      const formattedHost = boundHost.includes(":") ? `[${boundHost}]` : boundHost;
      boundAddress = {
        host: addr.address,
        port: addr.port,
        url: `http://${formattedHost}:${addr.port}`,
      };
      running = true;
      return boundAddress;
    },

    isRunning() {
      return running;
    },

    address() {
      return boundAddress;
    },

    beginSession(upstreamProxyUrl) {
      if (!running) {
        throw new Error("firecrawl proxy gateway is not running");
      }
      const parsedUpstream = parseUpstreamProxy(upstreamProxyUrl);
      const session = {
        id: ++sessionSeq,
        parsedUpstream,
        observedRequests: 0,
        sockets: new Set(),
      };
      activeSession = session;

      let ended = false;
      return {
        getObservedRequests() {
          return session.observedRequests;
        },
        end() {
          if (ended) {
            return;
          }
          ended = true;
          if (activeSession === session) {
            activeSession = null;
          }
          for (const sock of session.sockets) {
            if (!sock.destroyed) {
              sock.destroy();
            }
          }
          session.sockets.clear();
        },
      };
    },

    async close() {
      running = false;
      if (activeSession) {
        for (const sock of activeSession.sockets) {
          if (!sock.destroyed) {
            sock.destroy();
          }
        }
        activeSession.sockets.clear();
        activeSession = null;
      }
      await new Promise((resolve) => {
        server.close(() => resolve());
        if (typeof server.closeAllConnections === "function") {
          server.closeAllConnections();
        }
      });
    },
  };
}
