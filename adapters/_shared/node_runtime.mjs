/**
 * Shared HTTP server runtime for containerized Node.js scraping adapters.
 *
 * Implements the uniform adapter contract:
 *   - GET  /healthz -> 200 {"status": "ok", "adapter": "<slug>"}
 *   - POST /scrape  -> 200 ScrapeResponse JSON
 *
 * Guarantees:
 *   - Concurrency = 1 active scrape attempt per container (strict async mutex)
 *   - Periodic Linux cgroup memory sampling (~25ms) pinned to a single scope
 *   - Zero proxy credential echoing in errors, responses, or logs
 *   - HTML metadata/visible text extraction and allowlisted response headers
 *   - Optional PNG/JPEG -> WebP (quality=75) screenshot encoding via sharp
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

export const DEFAULT_BIND_ADDR = "127.0.0.1:8090";
export const DEFAULT_TIMEOUT_MS = 60000;
export const DEFAULT_SAMPLE_INTERVAL_MS = 25;
export const MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024;
export const DEFAULT_VISIBLE_TEXT_CHARS = 4000;
export const MAX_TITLE_CHARS = 500;
export const MAX_HEADER_VALUE_CHARS = 512;
export const TARGET_VIEWPORT_WIDTH = 1280;
export const TARGET_VIEWPORT_HEIGHT = 720;
export const DEFAULT_MEMORY_SCOPE = "container_cgroup";
export const STACK_MEMORY_SCOPE = "stack_cgroup";
export const PROCESS_FALLBACK_SCOPE = "process_fallback";

export const DEFAULT_CGROUP_PATHS = Object.freeze([
  "/sys/fs/cgroup/memory.current",
  "/sys/fs/cgroup/memory/memory.usage_in_bytes",
]);

export const ALLOWED_HEADERS = new Set([
  "content-type",
  "server",
  "cf-ray",
  "cf-mitigated",
  "x-datadome",
  "x-kpsdk-ct",
  "x-amzn-waf-action",
  "x-amzn-errortype",
  "x-px-blocked",
  "x-px-captcha",
  "x-iinfo",
  "x-frame-options",
  "location",
]);
export const ALLOWED_HEADER_PREFIXES = ["x-kpsdk-"];

const URL_CREDENTIALS_RE = /((?:https?|socks[45]h?):\/\/)([^/\s@]+)@/gi;
const VERSION_TOKEN_RE = /\b(\d+\.\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9._-]+)?)\b/;
export const MAX_TOOL_VERSION_CHARS = 64;

export function normalizeToolVersion(raw) {
  let cleaned = String(raw ?? "").replace(/\s+/g, " ").trim();
  if (/^[vV]\d/.test(cleaned)) {
    cleaned = cleaned.slice(1);
  }
  cleaned = cleaned.replace(/[^\x20-\x7e]/g, "");
  return cleaned.slice(0, MAX_TOOL_VERSION_CHARS).trim();
}

export function resolvePackageVersion(pkgName, { baseDir = process.cwd(), fallback = "" } = {}) {
  const name = String(pkgName || "").trim();
  if (name) {
    try {
      const pkgJsonPath = path.join(baseDir, "node_modules", ...name.split("/"), "package.json");
      const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
      const ver = normalizeToolVersion(parsed?.version);
      if (ver) {
        return ver;
      }
    } catch {
      // Fall back to reading direct dependency pin from local package.json if installed node_modules is absent.
    }
    try {
      const localPkg = JSON.parse(fs.readFileSync(path.join(baseDir, "package.json"), "utf8"));
      const rawSpec = localPkg?.dependencies?.[name] ?? localPkg?.devDependencies?.[name];
      if (typeof rawSpec === "string") {
        const stripped = rawSpec.trim().replace(/^[~^=><\s]+/, "");
        const ver = normalizeToolVersion(stripped);
        if (ver) {
          return ver;
        }
      }
    } catch {
      // Ignore missing package.json.
    }
  }
  return normalizeToolVersion(fallback);
}

export function resolveCommandVersion(binPath, args = ["--version"], { fallback = "", timeoutMs = 3000 } = {}) {
  try {
    const out = execFileSync(binPath, args, {
      encoding: "utf8",
      timeout: timeoutMs,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const match = String(out || "").match(VERSION_TOKEN_RE);
    if (match) {
      return normalizeToolVersion(match[1]);
    }
  } catch (err) {
    const combined = `${err?.stdout || ""}\n${err?.stderr || ""}`;
    const match = combined.match(VERSION_TOKEN_RE);
    if (match) {
      return normalizeToolVersion(match[1]);
    }
  }
  return normalizeToolVersion(fallback);
}

const NAMED_ENTITIES = Object.freeze({
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "-",
  mdash: "-",
});

let cachedSharpModule;

export function parseBindAddr(raw) {
  const addr = String(raw || "").trim() || DEFAULT_BIND_ADDR;
  if (addr.startsWith("[")) {
    const endIdx = addr.indexOf("]");
    if (endIdx === -1 || addr[endIdx + 1] !== ":") {
      throw new Error(`invalid bind address: ${addr}`);
    }
    const host = addr.slice(1, endIdx);
    const port = Number.parseInt(addr.slice(endIdx + 2), 10);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`invalid bind port: ${addr}`);
    }
    return { host, port };
  }
  const sep = addr.lastIndexOf(":");
  if (sep === -1) {
    throw new Error(`invalid bind address: ${addr}`);
  }
  const host = addr.slice(0, sep) || "0.0.0.0";
  const port = Number.parseInt(addr.slice(sep + 1), 10);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`invalid bind port: ${addr}`);
  }
  return { host, port };
}

export function parseProxyUrl(proxyUrl) {
  const cleaned = String(proxyUrl || "").trim();
  if (!cleaned) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }
  if (!parsed.protocol || !parsed.hostname) {
    return null;
  }
  const host = parsed.hostname.includes(":") && !parsed.hostname.startsWith("[")
    ? `[${parsed.hostname}]`
    : parsed.hostname;
  const portSuffix = parsed.port ? `:${parsed.port}` : "";
  const result = {
    server: `${parsed.protocol}//${host}${portSuffix}`,
  };
  if (parsed.username) {
    result.username = safeDecodeURIComponent(parsed.username);
  }
  if (parsed.password) {
    result.password = safeDecodeURIComponent(parsed.password);
  }
  return result;
}

function safeDecodeURIComponent(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function scrubProxyCredentials(text, proxyUrl = "") {
  if (!text) {
    return "";
  }
  let scrubbed = String(text).replace(URL_CREDENTIALS_RE, "$1<redacted>@");
  const cleanedProxy = String(proxyUrl || "").trim();
  if (cleanedProxy) {
    const safeProxy = cleanedProxy.replace(URL_CREDENTIALS_RE, "$1<redacted>@");
    scrubbed = scrubbed.split(cleanedProxy).join(safeProxy);
    const candidates = new Set();
    try {
      const parsed = new URL(cleanedProxy);
      if (parsed.username) {
        candidates.add(parsed.username);
        candidates.add(safeDecodeURIComponent(parsed.username));
      }
      if (parsed.password) {
        candidates.add(parsed.password);
        candidates.add(safeDecodeURIComponent(parsed.password));
      }
      if (parsed.username || parsed.password) {
        const pair = parsed.password ? `${parsed.username}:${parsed.password}` : parsed.username;
        candidates.add(pair);
        candidates.add(safeDecodeURIComponent(pair));
      }
    } catch {
      // Ignore malformed proxy_url; regex pass already stripped standard credentials.
    }
    const sorted = [...candidates].filter(Boolean).sort((a, b) => b.length - a.length);
    for (const secret of sorted) {
      scrubbed = scrubbed.split(secret).join("<redacted>");
    }
  }
  return scrubbed;
}

export function filterHeadersSubset(headers, proxyUrl = "") {
  if (!headers) {
    return {};
  }
  const entries = headers instanceof Headers
    ? [...headers.entries()]
    : headers instanceof Map
      ? [...headers.entries()]
      : Array.isArray(headers)
        ? headers
        : Object.entries(headers);

  const subset = {};
  for (const [rawKey, rawVal] of entries) {
    if (rawKey == null || rawVal == null) {
      continue;
    }
    const key = String(rawKey).trim().toLowerCase();
    if (!ALLOWED_HEADERS.has(key) && !ALLOWED_HEADER_PREFIXES.some((p) => key.startsWith(p))) {
      continue;
    }
    const valRaw = Array.isArray(rawVal) ? rawVal.join(", ") : String(rawVal);
    const collapsed = valRaw.replace(/\s+/g, " ").trim();
    if (!collapsed) {
      continue;
    }
    const safeVal = scrubProxyCredentials(collapsed, proxyUrl).slice(0, MAX_HEADER_VALUE_CHARS);
    if (subset[key] && subset[key] !== safeVal) {
      subset[key] = `${subset[key]}, ${safeVal}`.slice(0, MAX_HEADER_VALUE_CHARS);
    } else {
      subset[key] = safeVal;
    }
  }
  return subset;
}

function decodeHtmlEntities(input) {
  return input.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (match, entity) => {
    const lower = entity.toLowerCase();
    if (lower.startsWith("#x")) {
      const code = Number.parseInt(lower.slice(2), 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : match;
    }
    if (lower.startsWith("#")) {
      const code = Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : match;
    }
    return NAMED_ENTITIES[lower] ?? match;
  });
}

export function countCodePointsAndSlice(text, limit) {
  const s = String(text || "");
  let cpLen = 0;
  let cutIdx = s.length;
  for (let i = 0; i < s.length; i += 1) {
    if (limit > 0 && cpLen === limit) {
      cutIdx = i;
    }
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const n = s.charCodeAt(i + 1);
      if (n >= 0xdc00 && n <= 0xdfff) {
        i += 1;
      }
    }
    cpLen += 1;
  }
  return {
    sample: limit > 0 ? s.slice(0, cutIdx) : "",
    codePoints: cpLen,
  };
}

export function extractHtmlMetadata(htmlText, maxTextChars = DEFAULT_VISIBLE_TEXT_CHARS) {
  if (!htmlText) {
    return { title: "", visibleTextSample: "", visibleTextChars: 0 };
  }
  const src = String(htmlText);
  const withoutComments = src.replace(/<!--[\s\S]*?-->/g, " ");

  const titleMatch = withoutComments.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch
    ? countCodePointsAndSlice(
        decodeHtmlEntities(titleMatch[1].replace(/<[^>]+>/g, " "))
          .replace(/\s+/g, " ")
          .trim(),
        MAX_TITLE_CHARS,
      ).sample
    : "";

  const stripped = withoutComments
    .replace(/<(script|style|noscript|template|svg)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<title\b[^>]*>[\s\S]*?<\/title>/gi, " ")
    .replace(/<[^>]+>/g, " ");

  const limit = Math.max(1, Number(maxTextChars) || DEFAULT_VISIBLE_TEXT_CHARS);
  const fullVisibleText = decodeHtmlEntities(stripped)
    .replace(/\s+/g, " ")
    .trim();
  const { sample: visibleTextSample, codePoints: visibleTextChars } = countCodePointsAndSlice(
    fullVisibleText,
    limit,
  );

  return { title, visibleTextSample, visibleTextChars };
}

export function isWebpBuffer(buf) {
  return (
    Buffer.isBuffer(buf) &&
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  );
}

export function parseWebpDimensions(raw) {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw || []);
  if (!isWebpBuffer(buf) || buf.length < 30) {
    return null;
  }
  const chunkId = buf.subarray(12, 16).toString("ascii");
  if (chunkId === "VP8X") {
    const width = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
    const height = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    return width > 0 && height > 0 ? { width, height } : null;
  }
  if (chunkId === "VP8L") {
    if (buf[20] !== 0x2f) {
      return null;
    }
    const bits = buf.readUInt32LE(21);
    const width = (bits & 0x3fff) + 1;
    const height = ((bits >>> 14) & 0x3fff) + 1;
    return width > 0 && height > 0 ? { width, height } : null;
  }
  if (chunkId === "VP8 ") {
    if (buf[23] !== 0x9d || buf[24] !== 0x01 || buf[25] !== 0x2a) {
      return null;
    }
    const width = buf.readUInt16LE(26) & 0x3fff;
    const height = buf.readUInt16LE(28) & 0x3fff;
    return width > 0 && height > 0 ? { width, height } : null;
  }
  return null;
}

async function loadSharp() {
  if (cachedSharpModule !== undefined) {
    return cachedSharpModule;
  }
  try {
    const mod = await import("sharp");
    cachedSharpModule = mod.default || mod;
  } catch {
    cachedSharpModule = null;
  }
  return cachedSharpModule;
}

export async function encodeScreenshotWebpB64(
  rawBytes,
  {
    quality = 75,
    targetWidth = TARGET_VIEWPORT_WIDTH,
    targetHeight = TARGET_VIEWPORT_HEIGHT,
    sharpLoader = loadSharp,
  } = {},
) {
  if (!rawBytes || rawBytes.length === 0) {
    return "";
  }
  const buf = Buffer.isBuffer(rawBytes) ? rawBytes : Buffer.from(rawBytes);

  // Fast path when input is already an exact target-sized WebP buffer.
  if (isWebpBuffer(buf)) {
    const dims = parseWebpDimensions(buf);
    if (dims && dims.width === targetWidth && dims.height === targetHeight) {
      return buf.toString("base64");
    }
  }

  const sharpFn = await sharpLoader();
  if (!sharpFn) {
    return "";
  }

  // Keep per-image conversion failures isolated so corrupt input never poisons sharp.
  try {
    let pipeline = sharpFn(buf);
    const meta = await pipeline.metadata();
    if (meta?.width !== targetWidth || meta?.height !== targetHeight) {
      pipeline = pipeline.resize(targetWidth, targetHeight, {
        fit: "cover",
        position: "centre",
      });
    }
    const webpBuf = await pipeline.webp({ quality }).toBuffer();
    const outDims = parseWebpDimensions(webpBuf);
    if (!outDims || outDims.width !== targetWidth || outDims.height !== targetHeight) {
      return "";
    }
    return webpBuf.toString("base64");
  } catch {
    return "";
  }
}

const URL_IN_ERROR_RE = /https?:\/\/[^\s"'<>)]+/gi;
const HTML_ASCII_WS_RE = /[ \t\n\f\r]+/;
const HTML_RAW_OR_RCDATA_TAGS = new Set([
  "script",
  "style",
  "textarea",
  "title",
  "xmp",
  "iframe",
  "noembed",
  "noframes",
  "noscript",
]);
const CHROME_PROXY_ERROR_CODES = [
  "ERR_TUNNEL_CONNECTION_FAILED",
  "ERR_PROXY_CONNECTION_FAILED",
  "ERR_SOCKS_CONNECTION_FAILED",
];
const EXPLICIT_PROXY_ERROR_TOKENS = [
  "err_tunnel_connection_failed",
  "err_proxy_connection_failed",
  "err_socks_connection_failed",
  "connect tunnel failed",
  "tunnel connection failed",
  "proxyconnect",
];

function isAsciiWs(ch) {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\f" || ch === "\r";
}

function hasExactHtmlClassToken(classAttr, token) {
  if (!classAttr) return false;
  return classAttr.toLowerCase().split(HTML_ASCII_WS_RE).includes(token);
}

// Minimal quote-aware HTML tokenizer for detecting Chromium's built-in proxy neterror DOM
// without being fooled by `>` inside quoted attributes, comments, scripts, styles, or non-ASCII whitespace.
function scanChromeNeterrorHtml(html) {
  const src = String(html || "");
  const n = src.length;
  let i = 0;
  let hasNeterrorBody = false;
  let hasMainFrameError = false;
  let errorCode = "";
  let skipRawTag = ""; // "script" | "style"
  let templateDepth = 0;
  let errorCodeDivDepth = 0;
  let errorCodeText = "";

  while (i < n) {
    const lt = src.indexOf("<", i);
    if (lt === -1) {
      if (!skipRawTag && templateDepth === 0 && errorCodeDivDepth === 1) {
        errorCodeText += src.slice(i);
      }
      break;
    }
    if (lt > i && !skipRawTag && templateDepth === 0 && errorCodeDivDepth === 1) {
      errorCodeText += src.slice(i, lt);
    }

    // HTML comment <!-- ... -->
    if (!skipRawTag && src.startsWith("<!--", lt)) {
      const endComment = src.indexOf("-->", lt + 4);
      i = endComment === -1 ? n : endComment + 3;
      continue;
    }

    // Raw text elements (<script>, <style>): scan directly for matching closing tag.
    if (skipRawTag) {
      const closeRe = new RegExp(`</${skipRawTag}(?=[ \\t\\n\\f\\r/>])`, "gi");
      closeRe.lastIndex = lt;
      const m = closeRe.exec(src);
      if (!m) {
        break;
      }
      const closeGt = src.indexOf(">", m.index + skipRawTag.length + 2);
      i = closeGt === -1 ? n : closeGt + 1;
      skipRawTag = "";
      continue;
    }

    // Declarations / processing instructions (<!DOCTYPE ...>, <?...?>)
    const nextCh = src[lt + 1] || "";
    if (nextCh === "!" || nextCh === "?") {
      const gt = src.indexOf(">", lt + 2);
      i = gt === -1 ? n : gt + 1;
      continue;
    }

    // Start or end tag (HTML tag name starts with ASCII alpha and ends at ASCII whitespace, '/', or '>')
    let p = lt + 1;
    let isClosing = false;
    if (src[p] === "/") {
      isClosing = true;
      p++;
    }
    const nameStart = p;
    if (p < n && /[A-Za-z]/.test(src[p])) {
      p++;
      while (p < n && !isAsciiWs(src[p]) && src[p] !== "/" && src[p] !== ">") {
        p++;
      }
    }
    const tagName = src.slice(nameStart, p).toLowerCase();
    if (!tagName) {
      if (isClosing) {
        // Per HTML end-tag-open state: `</` not followed by an ASCII alpha enters bogus comment state until `>`.
        const gt = src.indexOf(">", p);
        i = gt === -1 ? n : gt + 1;
      } else {
        i = lt + 1;
      }
      continue;
    }

    const attrs = Object.create(null);
    let selfClosing = false;
    while (p < n) {
      while (p < n && isAsciiWs(src[p])) p++;
      if (p >= n) break;
      if (src[p] === ">") {
        p++;
        break;
      }
      if (src[p] === "/") {
        if (src[p + 1] === ">") {
          selfClosing = true;
          p += 2;
          break;
        }
        p++;
        continue;
      }
      const loopStart = p;
      const attrStart = p;
      while (p < n && !isAsciiWs(src[p]) && src[p] !== "=" && src[p] !== ">" && src[p] !== "/") {
        p++;
      }
      const attrName = src.slice(attrStart, p).toLowerCase();
      while (p < n && isAsciiWs(src[p])) p++;
      let attrVal = "";
      if (p < n && src[p] === "=") {
        p++;
        while (p < n && isAsciiWs(src[p])) p++;
        if (p < n && (src[p] === '"' || src[p] === "'")) {
          const quote = src[p++];
          const valStart = p;
          const endQuote = src.indexOf(quote, p);
          if (endQuote === -1) {
            attrVal = src.slice(valStart);
            p = n;
          } else {
            attrVal = src.slice(valStart, endQuote);
            p = endQuote + 1;
          }
        } else {
          const valStart = p;
          while (p < n && !isAsciiWs(src[p]) && src[p] !== ">") p++;
          attrVal = src.slice(valStart, p);
        }
      }
      if (attrName && !(attrName in attrs)) {
        attrs[attrName] = attrVal;
      }
      if (p === loopStart) {
        p++;
      }
    }
    i = p;

    if (tagName === "template") {
      if (isClosing) {
        if (templateDepth > 0) templateDepth--;
      } else if (!selfClosing) {
        templateDepth++;
      }
      continue;
    }
    if (templateDepth > 0) {
      continue;
    }

    if (!isClosing && !selfClosing && tagName === "plaintext") {
      break;
    }
    if (!isClosing && !selfClosing && HTML_RAW_OR_RCDATA_TAGS.has(tagName)) {
      skipRawTag = tagName;
      continue;
    }

    if (!isClosing) {
      if (tagName === "body" && hasExactHtmlClassToken(attrs.class, "neterror")) {
        hasNeterrorBody = true;
      } else if (tagName === "div") {
        if (String(attrs.id || "").trim().toLowerCase() === "main-frame-error") {
          hasMainFrameError = true;
        }
        if (!selfClosing) {
          if (errorCodeDivDepth > 0) {
            errorCodeDivDepth++;
          } else if (hasExactHtmlClassToken(attrs.class, "error-code")) {
            errorCodeDivDepth = 1;
            errorCodeText = "";
          }
        }
      }
    } else if (tagName === "div" && errorCodeDivDepth > 0) {
      errorCodeDivDepth--;
      if (errorCodeDivDepth === 0 && !errorCode) {
        const candidate = errorCodeText.trim().toUpperCase();
        if (CHROME_PROXY_ERROR_CODES.includes(candidate)) {
          errorCode = candidate;
        }
      }
    }
  }

  return hasNeterrorBody && hasMainFrameError ? errorCode : "";
}

function extractDiagnosticText(err, { stripUrls = false } = {}) {
  const name = String(err?.name || "").toLowerCase();
  let msg = String(err?.message || err || "").toLowerCase();
  const callLogIdx = msg.indexOf("\ncall log:");
  if (callLogIdx !== -1) {
    msg = msg.slice(0, callLogIdx);
  }
  if (stripUrls) {
    msg = msg.replace(URL_IN_ERROR_RE, "");
  }
  return `${name} ${msg}`;
}

function detectChromeProxyErrorCode(html, finalUrl, visibleText) {
  const lowerUrl = String(finalUrl || "").trim().toLowerCase();
  if (lowerUrl.startsWith("chrome-error://")) {
    const upperText = String(visibleText || "").toUpperCase();
    for (const code of CHROME_PROXY_ERROR_CODES) {
      if (upperText.includes(code)) {
        return code;
      }
    }
  }
  if (!html) {
    return "";
  }
  return scanChromeNeterrorHtml(html);
}

export function classifyErrorKind(err) {
  const name = String(err?.name || "").toLowerCase();
  const primaryNoUrls = extractDiagnosticText(err, { stripUrls: true });
  if (EXPLICIT_PROXY_ERROR_TOKENS.some((token) => primaryNoUrls.includes(token))) {
    return "proxy_error";
  }
  const combined = extractDiagnosticText(err, { stripUrls: false });
  if (primaryNoUrls.includes("timeout") || primaryNoUrls.includes("timed out") || name === "aborterror") {
    return "timeout";
  }
  if (combined.includes("proxy") || primaryNoUrls.includes("407") || primaryNoUrls.includes("tunnel")) {
    return "proxy_error";
  }
  if (
    combined.includes("econn") ||
    combined.includes("enotfound") ||
    combined.includes("dns") ||
    combined.includes("err_name_not_resolved") ||
    combined.includes("err_connection") ||
    combined.includes("tls") ||
    combined.includes("ssl") ||
    combined.includes("socket") ||
    combined.includes("network")
  ) {
    return "network_error";
  }
  if (
    combined.includes("browser") ||
    combined.includes("target closed") ||
    combined.includes("crash") ||
    combined.includes("chromium") ||
    combined.includes("firefox") ||
    combined.includes("cdp")
  ) {
    return "browser_error";
  }
  return "scrape_error";
}

function readCgroupBytes(filePath) {
  try {
    const raw = fs.readFileSync(filePath, "utf8").trim();
    if (!raw || raw === "max") {
      return null;
    }
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
  } catch {
    return null;
  }
}

function readProcessMemoryBytes() {
  const rss = process.memoryUsage().rss;
  return rss > 0 ? rss : 1024 * 1024;
}

export class MemorySampler {
  constructor({
    cgroupPaths = DEFAULT_CGROUP_PATHS,
    extraCgroupPaths = [],
    intervalMs = DEFAULT_SAMPLE_INTERVAL_MS,
    cgroupScope = DEFAULT_MEMORY_SCOPE,
  } = {}) {
    this._cgroupPaths = [...cgroupPaths];
    this._extraCgroupPaths = [...extraCgroupPaths];
    this._intervalMs = Math.max(5, Number(intervalMs) || DEFAULT_SAMPLE_INTERVAL_MS);
    this._cgroupScope = cgroupScope || DEFAULT_MEMORY_SCOPE;
    this.scope = PROCESS_FALLBACK_SCOPE;
    this._pinnedPaths = [];
    this.peakBytes = 0;
    this._timer = null;
  }

  _pinScope() {
    let primaryPath = null;
    let primaryBytes = 0;
    for (const p of this._cgroupPaths) {
      const val = readCgroupBytes(p);
      if (val !== null) {
        primaryPath = p;
        primaryBytes = val;
        break;
      }
    }
    if (primaryPath === null) {
      this._primaryPath = null;
      this._primaryPeakBytes = 0;
      this._pinnedPaths = [];
      this.scope = PROCESS_FALLBACK_SCOPE;
      this.peakBytes = readProcessMemoryBytes();
      return;
    }

    this._primaryPath = primaryPath;
    this._primaryPeakBytes = primaryBytes;

    if (this._cgroupScope === STACK_MEMORY_SCOPE) {
      // Only report stack_cgroup when EVERY configured sidecar cgroup path is readable.
      if (this._extraCgroupPaths.length > 0) {
        let total = primaryBytes;
        let allReadable = true;
        for (const extra of this._extraCgroupPaths) {
          const val = readCgroupBytes(extra);
          if (val === null) {
            allReadable = false;
            break;
          }
          total += val;
        }
        if (allReadable) {
          this._pinnedPaths = [primaryPath, ...this._extraCgroupPaths];
          this.scope = STACK_MEMORY_SCOPE;
          this.peakBytes = total;
          return;
        }
      }
      // Downgrade cleanly to container_cgroup rather than misreporting stack_cgroup.
      this._pinnedPaths = [primaryPath];
      this.scope = DEFAULT_MEMORY_SCOPE;
      this.peakBytes = primaryBytes;
      return;
    }

    this._pinnedPaths = [primaryPath];
    this.scope = this._cgroupScope;
    this.peakBytes = primaryBytes;
  }

  _sampleOnce() {
    if (this._pinnedPaths.length > 0) {
      // Always track the adapter container's own cgroup peak separately so that
      // if a sidecar cgroup disappears mid-attempt we downgrade cleanly to
      // container_cgroup without losing the adapter's true peak.
      const primaryVal = this._primaryPath ? readCgroupBytes(this._primaryPath) : null;
      if (primaryVal !== null && primaryVal > this._primaryPeakBytes) {
        this._primaryPeakBytes = primaryVal;
      }

      if (this.scope === STACK_MEMORY_SCOPE) {
        if (primaryVal === null) {
          return;
        }
        let total = primaryVal;
        for (const extra of this._extraCgroupPaths) {
          const val = readCgroupBytes(extra);
          if (val === null) {
            // Sidecar cgroup became unreadable mid-attempt: downgrade to container_cgroup.
            this.scope = DEFAULT_MEMORY_SCOPE;
            this._pinnedPaths = [this._primaryPath];
            this.peakBytes = this._primaryPeakBytes;
            return;
          }
          total += val;
        }
        if (total > this.peakBytes) {
          this.peakBytes = total;
        }
        return;
      }

      if (primaryVal !== null && primaryVal > this.peakBytes) {
        this.peakBytes = primaryVal;
      }
      return;
    }
    const rss = readProcessMemoryBytes();
    if (rss > this.peakBytes) {
      this.peakBytes = rss;
    }
  }

  start() {
    this._pinScope();
    this._timer = setInterval(() => this._sampleOnce(), this._intervalMs);
    if (typeof this._timer.unref === "function") {
      this._timer.unref();
    }
  }

  stop() {
    if (this._timer !== null) {
      clearInterval(this._timer);
      this._timer = null;
    }
    this._sampleOnce();
    const peakMemoryMb = Math.round((this.peakBytes / (1024 * 1024)) * 100) / 100;
    return { peakMemoryMb, memoryScope: this.scope };
  }
}

class AsyncMutex {
  constructor() {
    this._queue = Promise.resolve();
  }

  runExclusive(fn) {
    const next = this._queue.then(fn, fn);
    this._queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }
}

function validateTargetUrl(rawUrl) {
  const cleaned = String(rawUrl || "").trim();
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error("valid http or https url is required");
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.host) {
    throw new Error("valid http or https url is required");
  }
  return cleaned;
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        const err = new Error("request body too large");
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });

    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function writeJson(res, statusCode, payload) {
  const body = `${JSON.stringify(payload)}\n`;
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
  });
  res.end(body);
}

async function buildScrapeResponse({
  req,
  rawResult,
  timingMs,
  peakMemoryMb,
  memoryScope,
  supportsScreenshots,
  sharpLoader,
}) {
  const r = rawResult && typeof rawResult === "object" ? rawResult : {};
  const html = typeof r.html === "string" ? r.html : "";
  let title = typeof r.title === "string" ? r.title : "";
  let visibleText = typeof r.visible_text_sample === "string"
    ? r.visible_text_sample
    : typeof r.visibleTextSample === "string"
      ? r.visibleTextSample
      : "";

  const visibleTextIsRendered = Boolean(
    r.visible_text_is_rendered ?? r.visibleTextIsRendered,
  );
  let visibleTextChars = Number(r.visible_text_chars ?? r.visibleTextChars ?? 0) || 0;
  if (html && (!title || (!visibleText && !visibleTextIsRendered) || (visibleTextChars <= 0 && !visibleTextIsRendered))) {
    const extracted = extractHtmlMetadata(html);
    if (!title) title = extracted.title;
    if (!visibleText && !visibleTextIsRendered) visibleText = extracted.visibleTextSample;
    if (visibleTextChars <= 0 && !visibleTextIsRendered) visibleTextChars = extracted.visibleTextChars;
  }

  title = countCodePointsAndSlice(title.replace(/\s+/g, " ").trim(), MAX_TITLE_CHARS).sample;
  const normalizedVisible = visibleText.replace(/\s+/g, " ").trim();
  const slicedVisible = countCodePointsAndSlice(normalizedVisible, DEFAULT_VISIBLE_TEXT_CHARS);
  visibleTextChars = Math.max(visibleTextChars, slicedVisible.codePoints);
  visibleText = slicedVisible.sample;

  let bodyBytes = Number(r.body_bytes ?? r.bodyBytes ?? 0) || 0;
  if (bodyBytes <= 0 && html) {
    bodyBytes = Buffer.byteLength(html, "utf8");
  }

  const headersSubset = filterHeadersSubset(
    r.headers_subset ?? r.headersSubset,
    req.proxy_url,
  );
  const contentType = String(
    r.content_type ?? r.contentType ?? headersSubset["content-type"] ?? "",
  ).trim();
  if (contentType && !headersSubset["content-type"]) {
    headersSubset["content-type"] = contentType.slice(0, MAX_HEADER_VALUE_CHARS);
  }

  const finalUrl = scrubProxyCredentials(
    String(r.final_url ?? r.finalUrl ?? req.url).trim() || req.url,
    req.proxy_url,
  );
  let httpStatus = Number(r.http_status ?? r.httpStatus ?? 0) || 0;
  let errorKind = String(r.error_kind ?? r.errorKind ?? "");
  let errorMessage = scrubProxyCredentials(
    String(r.error_message ?? r.errorMessage ?? ""),
    req.proxy_url,
  );
  let finalContentType = contentType;
  let finalHeadersSubset = headersSubset;
  let finalVisibleIsRendered = visibleTextIsRendered;
  let skipScreenshot = false;

  if (!errorKind && httpStatus !== 407) {
    const chromeProxyCode = detectChromeProxyErrorCode(html, finalUrl, visibleText);
    if (chromeProxyCode) {
      httpStatus = 0;
      title = "";
      finalContentType = "";
      bodyBytes = 0;
      visibleText = "";
      visibleTextChars = 0;
      finalVisibleIsRendered = false;
      finalHeadersSubset = {};
      errorKind = "proxy_error";
      errorMessage = `chrome error page: net::${chromeProxyCode}`;
      skipScreenshot = true;
    }
  }

  const payload = {
    http_status: httpStatus,
    final_url: finalUrl,
    title,
    content_type: finalContentType,
    body_bytes: bodyBytes,
    visible_text_sample: visibleText,
    visible_text_chars: visibleTextChars,
    visible_text_is_rendered: finalVisibleIsRendered,
    headers_subset: finalHeadersSubset,
    timing_ms: Math.max(1, Math.round(timingMs)),
    peak_memory_mb: peakMemoryMb,
    memory_scope: memoryScope,
    error_kind: errorKind,
    error_message: errorMessage,
  };

  if (req.capture_screenshot && supportsScreenshots && !skipScreenshot) {
    let rawShot = r.screenshot_bytes ?? r.screenshotBytes ?? null;
    const rawB64 = String(r.screenshot_webp_b64 ?? r.screenshotWebpB64 ?? "").trim();
    if (!rawShot && rawB64) {
      try {
        const decoded = Buffer.from(rawB64, "base64");
        if (decoded.length > 0) {
          rawShot = decoded;
        }
      } catch {
        rawShot = null;
      }
    }
    const webpB64 = rawShot
      ? await encodeScreenshotWebpB64(rawShot, sharpLoader ? { sharpLoader } : undefined)
      : "";
    if (webpB64) {
      payload.screenshot_webp_b64 = webpB64;
    }
  }

  return payload;
}

export function createAdapterServer({
  adapterSlug,
  scrapeFn,
  supportsScreenshots = false,
  cgroupPaths = DEFAULT_CGROUP_PATHS,
  extraCgroupPaths = [],
  sampleIntervalMs = DEFAULT_SAMPLE_INTERVAL_MS,
  cgroupScope = DEFAULT_MEMORY_SCOPE,
  toolVersion = "",
  sharpLoader,
}) {
  const mutex = new AsyncMutex();
  const staticToolVersion =
    typeof toolVersion === "function" ? "" : normalizeToolVersion(toolVersion);

  const server = http.createServer(async (req, res) => {
    const pathname = (req.url || "/").split("?")[0];

    if (req.method === "GET" && pathname === "/healthz") {
      const payload = { status: "ok", adapter: adapterSlug };
      let currentVersion = staticToolVersion;
      if (typeof toolVersion === "function") {
        try {
          currentVersion = normalizeToolVersion(await toolVersion());
        } catch {
          currentVersion = "";
        }
      }
      if (currentVersion) {
        payload.tool_version = currentVersion;
      }
      writeJson(res, 200, payload);
      return;
    }

    if (req.method !== "POST" || pathname !== "/scrape") {
      writeJson(res, 404, { error: "not found" });
      return;
    }

    let rawBody;
    try {
      rawBody = await readBody(req, MAX_REQUEST_BODY_BYTES);
    } catch (err) {
      const code = err?.statusCode === 413 ? 413 : 400;
      writeJson(res, code, { error: code === 413 ? "request body too large" : "failed to read request body" });
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(rawBody.toString("utf8"));
    } catch {
      writeJson(res, 400, { error: "invalid json request body" });
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      writeJson(res, 400, { error: "json object request body is required" });
      return;
    }

    let targetUrl;
    try {
      targetUrl = validateTargetUrl(parsed.url);
    } catch (err) {
      writeJson(res, 400, { error: err.message });
      return;
    }

    const parsedTimeout = Number.parseInt(String(parsed.timeout_ms ?? DEFAULT_TIMEOUT_MS), 10);
    const timeoutMs = Number.isFinite(parsedTimeout) && parsedTimeout > 0
      ? parsedTimeout
      : DEFAULT_TIMEOUT_MS;

    const scrapeReq = {
      url: targetUrl,
      proxy_url: String(parsed.proxy_url || "").trim(),
      timeout_ms: timeoutMs,
      capture_screenshot: Boolean(parsed.capture_screenshot),
    };

    // Enforce strict concurrency = 1 active attempt per container.
    const payload = await mutex.runExclusive(async () => {
      const startNs = process.hrtime.bigint();
      const sampler = new MemorySampler({
        cgroupPaths,
        extraCgroupPaths,
        intervalMs: sampleIntervalMs,
        cgroupScope,
      });
      sampler.start();

      let rawResult = null;
      let caughtErr = null;
      try {
        rawResult = await scrapeFn(scrapeReq);
      } catch (err) {
        caughtErr = err;
      }

      const { peakMemoryMb, memoryScope } = sampler.stop();
      const timingMs = Math.max(1, Number((process.hrtime.bigint() - startNs) / 1_000_000n));

      if (caughtErr !== null) {
        const errKind = classifyErrorKind(caughtErr);
        const errText = caughtErr instanceof Error
          ? `${caughtErr.name}: ${caughtErr.message}`
          : String(caughtErr);
        return buildScrapeResponse({
          req: scrapeReq,
          rawResult: {
            http_status: 0,
            final_url: scrapeReq.url,
            error_kind: errKind,
            error_message: errText,
          },
          timingMs,
          peakMemoryMb,
          memoryScope,
          supportsScreenshots,
        });
      }

      return buildScrapeResponse({
        req: scrapeReq,
        rawResult,
        timingMs,
        peakMemoryMb,
        memoryScope,
        supportsScreenshots,
        sharpLoader,
      });
    });

    writeJson(res, 200, payload);
  });

  server.headersTimeout = 15_000;
  server.requestTimeout = 180_000;
  return server;
}

export function serveAdapter({
  adapterSlug,
  scrapeFn,
  supportsScreenshots = false,
  cgroupScope = DEFAULT_MEMORY_SCOPE,
  extraCgroupPaths = [],
  toolVersion = "",
}) {
  const { host, port } = parseBindAddr(process.env.ADAPTER_BIND_ADDR);
  const server = createAdapterServer({
    adapterSlug,
    scrapeFn,
    supportsScreenshots,
    cgroupScope,
    extraCgroupPaths,
    toolVersion,
  });

  const shutdown = (sig) => {
    process.stderr.write(`[${adapterSlug}] received ${sig}; shutting down\n`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  server.listen(port, host, () => {
    process.stderr.write(`[${adapterSlug}] listening on ${host}:${port}\n`);
  });

  return server;
}

// ---------------------------------------------------------------------------
// Shared browser navigation, challenge-settle & final-response helpers
// ---------------------------------------------------------------------------

export const CHALLENGE_SETTLE_MAX_MS = 18_000;
const CHALLENGE_STATUSES = new Set([202, 403, 405, 429, 503]);
const CHALLENGE_HEADERS = new Set([
  "cf-mitigated",
  "x-amzn-waf-action",
  "x-datadome",
  "x-kpsdk-ct",
  "x-px-blocked",
  "x-px-captcha",
  "x-iinfo",
]);
const CHALLENGE_TITLE_TOKENS = [
  "just a moment",
  "checking your browser",
  "attention required",
  "one more step",
  "ddos-guard",
  "pardon our interruption",
  "human verification",
  "verify you are human",
  "robot or human",
  "access to this page has been denied",
  "bot verification",
];
const CHALLENGE_INTERSTITIAL_TEXT_TOKENS = [
  "click the button below to continue shopping",
  "enter the characters you see below",
];
const CHALLENGE_SPINNER_TEXT_TOKENS = [
  "client challenge",
  "verifying the device",
];
const CHALLENGE_HTML_TOKENS = [
  "/cdn-cgi/challenge-platform",
  "window._cf_chl_opt",
  "cf-browser-verification",
  "cf-turnstile",
  "challenges.cloudflare.com",
  "awswaf",
  "aws-waf-captcha",
  "gokuprops",
  "challenge.js",
  "captcha-delivery.com",
  "geo.captcha-delivery.com",
  "_kpsdk",
  "ips.js",
  "_incapsula_resource",
  "px-captcha",
  "bm-verify",
  'http-equiv="refresh"',
  "http-equiv='refresh'",
];

export function isNavigationInFlightError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  return (
    msg.includes("page is navigating") ||
    msg.includes("execution context was destroyed") ||
    msg.includes("navigating and changing the content")
  );
}

export function isTimeoutError(err) {
  const name = String(err?.name || "").toLowerCase();
  const msg = String(err?.message || err || "").toLowerCase();
  return name.includes("timeout") || msg.includes("timeout") || msg.includes("timed out");
}

export function looksLikeChallenge(httpStatus, headers, title, htmlText, renderedText = null) {
  const lowerTitle = String(title || "").trim().toLowerCase();
  if (lowerTitle && CHALLENGE_TITLE_TOKENS.some((tok) => lowerTitle.includes(tok))) {
    return true;
  }

  const html = String(htmlText || "");
  const sampleHtml = html.slice(0, 32768).toLowerCase();
  if (CHALLENGE_HTML_TOKENS.some((tok) => sampleHtml.includes(tok))) {
    if (CHALLENGE_STATUSES.has(Number(httpStatus)) || html.length < 40_000) {
      return true;
    }
  }

  const headerEntries = headers && typeof headers === "object" ? Object.entries(headers) : [];
  const hasWafHeader = headerEntries.some(([k]) => {
    const lk = String(k).trim().toLowerCase();
    return CHALLENGE_HEADERS.has(lk) || lk.startsWith("x-kpsdk-");
  });

  const isChallengeStatus = CHALLENGE_STATUSES.has(Number(httpStatus));
  const renderedTextAvailable = typeof renderedText === "string";
  const visibleTextSample = renderedTextAvailable
    ? renderedText.replace(/\s+/g, " ").trim().slice(0, 2000)
    : extractHtmlMetadata(html.slice(0, 65536), 2000).visibleTextSample;
  const lowerVisible = visibleTextSample.toLowerCase();

  // Evaluate challenge phrase tokens strictly against rendered visible text when
  // available (never hidden DOM elements) and gate them to challenge-sized pages
  // so genuine HTTP 200 pages/articles never stall in the settle loop.
  if (
    CHALLENGE_INTERSTITIAL_TEXT_TOKENS.some((tok) => lowerVisible.includes(tok))
  ) {
    if (lowerVisible.length < 600 || (isChallengeStatus && lowerVisible.length < 1200)) {
      return true;
    }
  }

  if (
    CHALLENGE_SPINNER_TEXT_TOKENS.some(
      (tok) => lowerVisible.includes(tok) || (lowerTitle && lowerTitle.includes(tok)),
    )
  ) {
    if (lowerVisible.length < 600 || (isChallengeStatus && lowerVisible.length < 1200)) {
      return true;
    }
  }

  if (isChallengeStatus) {
    if (hasWafHeader || visibleTextSample.length < 250 || html.length < 20_000) {
      return true;
    }
  }

  if (html.length < 12_000 && visibleTextSample.length < 40) {
    return true;
  }

  return false;
}

export function attachMainFrameResponseTracker(page) {
  const state = {
    status: 0,
    headers: {},
    url: "",
    navSeq: 0,
  };

  const onResponse = (resp) => {
    try {
      const frame = typeof resp?.frame === "function" ? resp.frame() : resp?.frame;
      const mainFrame = typeof page?.mainFrame === "function" ? page.mainFrame() : page?.mainFrame;
      if (mainFrame && frame && frame !== mainFrame) {
        return;
      }
      const reqObj = typeof resp?.request === "function" ? resp.request() : resp?.request;
      if (reqObj && typeof reqObj.isNavigationRequest === "function" && !reqObj.isNavigationRequest()) {
        return;
      }
      const status = Number(typeof resp?.status === "function" ? resp.status() : resp?.status || 0);
      if (status > 0) {
        state.status = status;
        const hdrs = typeof resp?.headers === "function" ? resp.headers() : resp?.headers;
        state.headers = hdrs && typeof hdrs === "object" ? { ...hdrs } : {};
        state.url = String(typeof resp?.url === "function" ? resp.url() : resp?.url || "");
        state.navSeq += 1;
      }
    } catch {
      // ignore response listener errors on torn-down pages
    }
  };

  if (page && typeof page.on === "function") {
    page.on("response", onResponse);
  }
  return state;
}

function raceDeadline(promise, ms, label = "operation timed out") {
  const rawMs = Number(ms);
  if (!Number.isFinite(rawMs) || rawMs <= 0) {
    promise.catch?.(() => {});
    const err = new Error(label);
    err.name = "TimeoutError";
    return Promise.reject(err);
  }
  const budget = Math.max(1, Math.floor(rawMs));
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(label);
      err.name = "TimeoutError";
      reject(err);
    }, budget);
    timer.unref?.();
  });
  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

export async function safePageContent(page, retries = 3, deadlineMs = null) {
  let lastErr = null;
  const maxAttempts = Math.max(1, Number(retries) || 1);
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      if (deadlineMs !== null) {
        const rem = deadlineMs - Date.now();
        if (rem <= 0) {
          if (lastErr) throw lastErr;
          const err = new Error("page.content exceeded scrape deadline");
          err.name = "TimeoutError";
          throw err;
        }
        const p = page.content();
        return String((await raceDeadline(p, rem, "page.content timed out")) || "");
      }
      return String((await page.content()) || "");
    } catch (err) {
      lastErr = err;
      if (!isNavigationInFlightError(err) || attempt + 1 >= maxAttempts) {
        throw err;
      }
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        throw err;
      }
      const loadRem = deadlineMs === null ? 2000 : Math.min(2000, deadlineMs - Date.now());
      if (loadRem > 0 && typeof page.waitForLoadState === "function") {
        await page.waitForLoadState("load", { timeout: loadRem }).catch(() => {});
      }
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        continue;
      }
      const sleepMs = deadlineMs === null ? 300 : Math.max(0, Math.min(300, deadlineMs - Date.now()));
      if (sleepMs > 0) {
        await new Promise((r) => setTimeout(r, sleepMs));
      }
    }
  }
  if (lastErr) throw lastErr;
  return "";
}

function resolveResponseMeta(tracker, initialResponse) {
  let status = Number(tracker?.status || 0);
  let headers = tracker?.headers && typeof tracker.headers === "object" ? { ...tracker.headers } : {};
  if (status <= 0 && initialResponse) {
    try {
      status = Number(
        typeof initialResponse.status === "function" ? initialResponse.status() : initialResponse.status || 0,
      );
      const hdrs =
        typeof initialResponse.headers === "function" ? initialResponse.headers() : initialResponse.headers;
      if (hdrs && typeof hdrs === "object") {
        headers = { ...hdrs };
      }
    } catch {
      // ignore
    }
  }
  return { status, headers };
}

function computeGotoTimeoutMs(deadlineMs, timeoutMs) {
  const remMs = deadlineMs - Date.now();
  if (remMs <= 0) {
    return 0;
  }
  const reserveMs = Math.min(4000, Math.max(1500, Math.floor(timeoutMs * 0.15)));
  if (remMs > reserveMs + 500) {
    return remMs - reserveMs;
  }
  return Math.max(1, Math.min(remMs, remMs >= 2 ? Math.floor(remMs / 2) : remMs));
}

function readPageUrlSafe(page) {
  try {
    return String((typeof page?.url === "function" ? page.url() : page?.url) || "");
  } catch {
    return "";
  }
}

export async function readRenderedSnapshot(
  page,
  deadlineMs = null,
  {
    retries = 3,
    fallbackHtml = "",
    allowContentFallback = true,
    maxTextChars = DEFAULT_VISIBLE_TEXT_CHARS,
  } = {},
) {
  const limit = Math.max(1, Number(maxTextChars) || DEFAULT_VISIBLE_TEXT_CHARS);
  const maxAttempts = Math.max(1, Number(retries) || 1);

  if (page && typeof page.evaluate === "function") {
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        break;
      }
      try {
        const evalPromise = page.evaluate((textLimit) => {
          const docEl = document.documentElement;
          const body = document.body;
          const hasBodyInnerText = Boolean(body && typeof body.innerText === "string");
          const normText = hasBodyInnerText ? body.innerText.replace(/\s+/g, " ").trim() : null;
          let cpLen = 0;
          let sample = null;
          if (normText !== null) {
            let cutIdx = normText.length;
            for (let i = 0; i < normText.length; i += 1) {
              if (cpLen === textLimit) {
                cutIdx = i;
              }
              const c = normText.charCodeAt(i);
              if (c >= 0xd800 && c <= 0xdbff && i + 1 < normText.length) {
                const n = normText.charCodeAt(i + 1);
                if (n >= 0xdc00 && n <= 0xdfff) i += 1;
              }
              cpLen += 1;
            }
            sample = normText.slice(0, cutIdx);
          }
          const locHref = window.location && typeof window.location.href === "string"
            ? window.location.href
            : "";
          return {
            html: docEl && typeof docEl.outerHTML === "string" ? docEl.outerHTML : "",
            innerText: sample,
            innerTextLen: cpLen,
            title: typeof document.title === "string" ? document.title : "",
            url: locHref,
          };
        }, limit);

        let raw;
        if (deadlineMs !== null) {
          const rem = deadlineMs - Date.now();
          if (rem <= 0) {
            evalPromise.catch?.(() => {});
            break;
          }
          raw = await raceDeadline(
            evalPromise,
            Math.min(5000, rem),
            "readRenderedSnapshot timed out",
          );
        } else {
          raw = await evalPromise;
        }

        if (raw && typeof raw === "object") {
          let html = typeof raw.html === "string" ? raw.html : "";
          const hasInnerText = typeof raw.innerText === "string";
          const normInner = hasInnerText ? raw.innerText.replace(/\s+/g, " ").trim() : "";
          const slicedInner = countCodePointsAndSlice(normInner, limit);
          const innerText = slicedInner.sample;
          const innerTextLen = Math.max(slicedInner.codePoints, Number(raw.innerTextLen || 0) || 0);
          const title = typeof raw.title === "string"
            ? countCodePointsAndSlice(raw.title.replace(/\s+/g, " ").trim(), MAX_TITLE_CHARS).sample
            : "";
          const pageUrl = readPageUrlSafe(page);
          const url = (typeof raw.url === "string" && raw.url.trim()) ? raw.url.trim() : pageUrl;

          if (!html && allowContentFallback && typeof page.content === "function") {
            if (deadlineMs === null || Date.now() < deadlineMs) {
              html = await safePageContent(page, 1, deadlineMs).catch(() => fallbackHtml);
            }
          }
          if (!html && fallbackHtml) {
            html = fallbackHtml;
          }
          return {
            html,
            innerText,
            innerTextLen,
            hasInnerText,
            title,
            url,
            fromEval: true,
          };
        }
        break;
      } catch (err) {
        if (
          isNavigationInFlightError(err) &&
          attempt + 1 < maxAttempts &&
          (deadlineMs === null || Date.now() < deadlineMs)
        ) {
          const loadRem = deadlineMs === null ? 2000 : Math.min(2000, deadlineMs - Date.now());
          if (loadRem > 0 && typeof page.waitForLoadState === "function") {
            await page.waitForLoadState("load", { timeout: loadRem }).catch(() => {});
          }
          const sleepMs = deadlineMs === null ? 250 : Math.max(0, Math.min(250, deadlineMs - Date.now()));
          if (sleepMs > 0) {
            await new Promise((r) => setTimeout(r, sleepMs));
          }
          continue;
        }
        break;
      }
    }
  }

  let html = "";
  if (fallbackHtml && !allowContentFallback) {
    html = fallbackHtml;
  } else if (page && typeof page.content === "function") {
    try {
      html = await safePageContent(page, retries, deadlineMs);
    } catch (err) {
      if (fallbackHtml) {
        html = fallbackHtml;
      } else {
        throw err;
      }
    }
  } else {
    html = fallbackHtml;
  }

  let title = "";
  if (page && typeof page.title === "function") {
    const titleRemMs = deadlineMs === null ? 2000 : deadlineMs - Date.now();
    if (titleRemMs > 0) {
      title = await raceDeadline(
        page.title().catch(() => ""),
        Math.min(2000, titleRemMs),
        "page.title timed out",
      ).catch(() => "");
    }
  }

  return {
    html,
    innerText: "",
    hasInnerText: false,
    title: String(title || "").replace(/\s+/g, " ").trim().slice(0, MAX_TITLE_CHARS),
    url: readPageUrlSafe(page),
    fromEval: false,
  };
}

export async function navigateAndCapturePlaywright(
  page,
  req,
  {
    skipGoto = false,
    initialResponse = null,
    tracker = null,
    deadlineMs = null,
    maxChallengeSettleMs = CHALLENGE_SETTLE_MAX_MS,
    allowScreenshot = true,
  } = {},
) {
  const timeoutMs = Math.max(50, Number(req.timeout_ms) || DEFAULT_TIMEOUT_MS);
  const deadline = deadlineMs !== null ? deadlineMs : Date.now() + timeoutMs;
  const state = tracker || attachMainFrameResponseTracker(page);

  let response = initialResponse;
  let navTimedOut = false;
  let partialHtml = "";
  if (!skipGoto) {
    const gotoTimeout = computeGotoTimeoutMs(deadline, timeoutMs);
    if (gotoTimeout <= 0) {
      throw new Error("TimeoutError: scrape deadline exceeded before navigation");
    }
    try {
      response = await page.goto(req.url, {
        waitUntil: "load",
        timeout: gotoTimeout,
      });
    } catch (err) {
      if (!isTimeoutError(err)) {
        throw err;
      }
      navTimedOut = true;
      const curUrl = readPageUrlSafe(page);
      try {
        partialHtml = await safePageContent(page, 2, deadline);
      } catch {
        partialHtml = "";
      }
      if (
        Number(state.status || 0) <= 0 &&
        (!partialHtml || partialHtml.length < 200 || curUrl === "" || curUrl === "about:blank")
      ) {
        throw err;
      }
    }
  }

  const remMs = deadline - Date.now();
  if (!navTimedOut && remMs > 1500 && typeof page.waitForLoadState === "function") {
    const idleMs = Math.min(3000, Math.max(500, Math.floor(remMs / 4)));
    await page.waitForLoadState("networkidle", { timeout: idleMs }).catch(() => {});
  }

  const captureFrameSnapshot = async (opts = {}) => {
    const seqBefore = Number(state.navSeq || 0);
    const metaBefore = resolveResponseMeta(state, response);
    const urlBefore = String(state.url || "");
    let snap = await readRenderedSnapshot(page, deadline, opts);
    let seqAfter = Number(state.navSeq || 0);
    let meta = metaBefore;
    let trackerUrl = urlBefore;
    let navDrifted = false;
    if (seqAfter !== seqBefore) {
      if (deadline - Date.now() > 150) {
        const retrySeqBefore = Number(state.navSeq || 0);
        const retryMetaBefore = resolveResponseMeta(state, response);
        const retryUrlBefore = String(state.url || "");
        try {
          snap = await readRenderedSnapshot(page, deadline, {
            retries: 1,
            allowContentFallback: true,
          });
          seqAfter = Number(state.navSeq || 0);
          if (seqAfter === retrySeqBefore) {
            meta = retryMetaBefore;
            trackerUrl = retryUrlBefore;
          } else {
            meta = resolveResponseMeta(state, response);
            trackerUrl = String(state.url || "");
            navDrifted = true;
          }
        } catch {
          // Keep pre-drift snapshot paired with its matching pre-drift metadata.
          seqAfter = seqBefore;
          navDrifted = true;
        }
      } else {
        // No budget to re-read DOM after mid-read navigation; keep metadata aligned with snap.
        seqAfter = seqBefore;
        navDrifted = true;
      }
    }
    return {
      ...snap,
      httpStatus: meta.status,
      rawHeaders: meta.headers,
      trackerUrl,
      navSeq: seqAfter,
      navDrifted,
    };
  };

  let snapshot = await captureFrameSnapshot({
    retries: 3,
    fallbackHtml: partialHtml,
    allowContentFallback: !(navTimedOut && partialHtml),
  });

  const reserveMs = Math.min(2000, Math.floor(timeoutMs * 0.15));
  const settleDeadline = Math.min(deadline - reserveMs, Date.now() + maxChallengeSettleMs);
  while (
    Date.now() < settleDeadline &&
    looksLikeChallenge(
      snapshot.httpStatus,
      snapshot.rawHeaders,
      snapshot.title,
      snapshot.html,
      snapshot.hasInnerText ? snapshot.innerText : null,
    )
  ) {
    const prevSeq = Number(state.navSeq || 0);
    const stepMs = Math.min(1000, settleDeadline - Date.now());
    if (stepMs <= 0) {
      break;
    }
    if (typeof page.waitForTimeout === "function") {
      await page.waitForTimeout(stepMs).catch(() => {});
    } else {
      await new Promise((r) => setTimeout(r, stepMs));
    }
    if (Number(state.navSeq || 0) > prevSeq && typeof page.waitForLoadState === "function") {
      const loadRem = settleDeadline - Date.now();
      if (loadRem > 300) {
        await page.waitForLoadState("load", { timeout: Math.min(3000, loadRem) }).catch(() => {});
        const idleRem = settleDeadline - Date.now();
        if (idleRem > 300) {
          await page.waitForLoadState("networkidle", { timeout: Math.min(1500, idleRem) }).catch(() => {});
        }
      }
    }
    try {
      snapshot = await captureFrameSnapshot({ retries: 3 });
    } catch {
      continue;
    }
  }

  const preShotNavSeq = Number(snapshot.navSeq || 0);
  const preShotUrl = String(snapshot.url || "");
  let screenshotBytes = null;
  let screenshotAttempted = false;
  let screenshotRetried = false;
  if (allowScreenshot && req.capture_screenshot && typeof page.screenshot === "function") {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const remShot = deadline - Date.now();
      if (remShot <= 250) {
        break;
      }
      screenshotAttempted = true;
      const shotMs = Math.min(5000, remShot);
      const shotCallSeqBefore = Number(state.navSeq || 0);
      const shotCallUrlBefore = readPageUrlSafe(page);
      try {
        screenshotBytes = await page.screenshot({
          type: "png",
          fullPage: false,
          timeout: shotMs,
        });
        const shotCallSeqAfter = Number(state.navSeq || 0);
        const shotCallUrlAfter = readPageUrlSafe(page);
        const shotCallUrlChanged = Boolean(
          shotCallUrlBefore && shotCallUrlBefore !== "about:blank" &&
          shotCallUrlAfter && shotCallUrlAfter !== "about:blank" &&
          shotCallUrlAfter !== shotCallUrlBefore
        );
        if (shotCallSeqAfter !== shotCallSeqBefore || shotCallUrlChanged) {
          // A navigation committed while page.screenshot() was in flight, so the
          // captured pixels may belong to the prior document rather than the new one.
          screenshotBytes = null;
        }
        break;
      } catch (err) {
        if (isNavigationInFlightError(err) && Date.now() < deadline && typeof page.waitForLoadState === "function") {
          const loadBudget = deadline - Date.now();
          if (loadBudget > 250) {
            screenshotRetried = true;
            await page.waitForLoadState("load", { timeout: Math.min(1500, loadBudget) }).catch(() => {});
            continue;
          }
        }
        screenshotBytes = null;
        break;
      }
    }
  }

  // Synchronize final DOM, rendered text, title, URL, status, and headers right after
  // screenshot capture (or whenever navigation/URL shifted) so verdict and screenshot
  // always describe the exact same rendered frame. If navigation occurred before/during
  // screenshot capture and the post-screenshot refresh fails, is skipped due to budget,
  // or crosses yet another navigation or route change, drop the screenshot so stale
  // page metadata is never paired with a different page's screenshot.
  const seqAfterShot = Number(state.navSeq || 0);
  const urlAfterShot = readPageUrlSafe(page);
  const urlShifted = Boolean(urlAfterShot && urlAfterShot !== "about:blank" && urlAfterShot !== preShotUrl);
  const navShifted = seqAfterShot !== preShotNavSeq;
  const shotDrifted = navShifted || urlShifted || screenshotRetried;
  let postSyncOk = false;
  let urlChangedDuringRefresh = false;

  if ((screenshotAttempted || navShifted || urlShifted) && deadline - Date.now() > 50) {
    const refreshSeqBefore = Number(state.navSeq || 0);
    try {
      const postSnapshot = await captureFrameSnapshot({
        retries: 2,
        allowContentFallback: true,
      });
      const refreshSeqAfter = Number(state.navSeq || 0);
      const hasContent = Boolean(postSnapshot.html || postSnapshot.fromEval);
      const crossedNavDuringRefresh = (
        refreshSeqAfter !== refreshSeqBefore ||
        Number(postSnapshot.navSeq || 0) !== refreshSeqAfter ||
        Boolean(postSnapshot.navDrifted)
      );
      if (hasContent && !crossedNavDuringRefresh) {
        snapshot = postSnapshot;
        const postUrl = String(postSnapshot.url || "");
        urlChangedDuringRefresh = Boolean(
          urlAfterShot && urlAfterShot !== "about:blank" &&
          postUrl && postUrl !== "about:blank" &&
          postUrl !== urlAfterShot
        );
        postSyncOk = refreshSeqAfter === seqAfterShot && !urlChangedDuringRefresh;
      } else if (hasContent && !postSnapshot.navDrifted) {
        snapshot = postSnapshot;
        postSyncOk = false;
      }
    } catch {
      // Keep the last consistent pre-screenshot snapshot + metadata pair.
      postSyncOk = false;
    }
  }

  if (screenshotBytes !== null) {
    if (urlChangedDuringRefresh || (shotDrifted && !postSyncOk)) {
      screenshotBytes = null;
    } else if (Number(snapshot.navSeq || 0) !== seqAfterShot) {
      screenshotBytes = null;
    }
  }

  const headersSubset = filterHeadersSubset(snapshot.rawHeaders, req.proxy_url);
  let finalUrl = snapshot.url;
  if (!finalUrl || finalUrl === "about:blank") {
    finalUrl = snapshot.trackerUrl || req.url;
  }

  let visibleTextSample;
  let visibleTextChars;
  if (snapshot.hasInnerText) {
    visibleTextSample = snapshot.innerText;
    visibleTextChars = Math.max(
      countCodePointsAndSlice(visibleTextSample, 0).codePoints,
      Number(snapshot.innerTextLen || 0) || 0,
    );
  } else {
    const extracted = extractHtmlMetadata(snapshot.html, DEFAULT_VISIBLE_TEXT_CHARS);
    visibleTextSample = extracted.visibleTextSample;
    visibleTextChars = extracted.visibleTextChars;
  }

  return {
    http_status: snapshot.httpStatus,
    final_url: finalUrl,
    title: String(snapshot.title || ""),
    content_type: headersSubset["content-type"] || "",
    body_bytes: Buffer.byteLength(snapshot.html, "utf8"),
    visible_text_sample: visibleTextSample,
    visible_text_chars: visibleTextChars,
    visible_text_is_rendered: Boolean(snapshot.hasInnerText),
    headers_subset: headersSubset,
    html: snapshot.html,
    screenshot_bytes: screenshotBytes,
  };
}
