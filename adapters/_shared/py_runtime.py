"""Shared HTTP server runtime for containerized Python scraping adapters.

Implements the uniform adapter contract:
  - GET  /healthz -> 200 {"status": "ok", "adapter": "<slug>"}
  - POST /scrape  -> 200 ScrapeResponse JSON

Guarantees:
  - Concurrency = 1 active scrape attempt per container (strict mutex)
  - Periodic Linux cgroup memory sampling (~25ms) pinned to a single scope
  - Zero proxy credential echoing in errors, responses, or logs
  - HTML metadata/visible text extraction and allowlisted response headers
  - Optional PNG/JPEG -> WebP (quality=75) screenshot encoding via Pillow
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import html as html_lib
from html.parser import HTMLParser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import metadata as importlib_metadata
import io
import json
import os
import re
import resource
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from typing import Any, Callable, Iterable, Mapping, Sequence
from urllib.parse import unquote, urlparse

DEFAULT_BIND_ADDR = "127.0.0.1:8090"
DEFAULT_TIMEOUT_MS = 60000
DEFAULT_SAMPLE_INTERVAL_SEC = 0.025
MAX_REQUEST_BODY_BYTES = 1 * 1024 * 1024
DEFAULT_VISIBLE_TEXT_CHARS = 4000
MAX_TITLE_CHARS = 500
MAX_HEADER_VALUE_CHARS = 512
TARGET_VIEWPORT_WIDTH = 1280
TARGET_VIEWPORT_HEIGHT = 720
DEFAULT_MEMORY_SCOPE = "container_cgroup"
PROCESS_FALLBACK_SCOPE = "process_fallback"

DEFAULT_CGROUP_PATHS = (
    "/sys/fs/cgroup/memory.current",
    "/sys/fs/cgroup/memory/memory.usage_in_bytes",
)

ALLOWED_HEADERS = frozenset(
    {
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
    }
)
ALLOWED_HEADER_PREFIXES = ("x-kpsdk-",)

_URL_CREDENTIALS_RE = re.compile(
    r"((?:https?|socks[45]h?)://)([^/\s@]+)@",
    re.IGNORECASE,
)
_WHITESPACE_RE = re.compile(r"\s+")
_IGNORED_HTML_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})
_VERSION_TOKEN_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9._-]+)?)\b")
MAX_TOOL_VERSION_CHARS = 64


def normalize_tool_version(raw: str | None) -> str:
    """Normalize a reported tool version into a compact, single-line printable token."""
    cleaned = _WHITESPACE_RE.sub(" ", str(raw or "")).strip()
    if cleaned.startswith(("v", "V")) and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]
    cleaned = "".join(ch for ch in cleaned if 32 <= ord(ch) < 127)
    return cleaned[:MAX_TOOL_VERSION_CHARS].strip()


def resolve_package_version(dist_name: str, fallback: str = "") -> str:
    """Return the installed Python distribution version via importlib.metadata."""
    name = (dist_name or "").strip()
    if name:
        try:
            ver = normalize_tool_version(importlib_metadata.version(name))
            if ver:
                return ver
        except Exception:
            pass
    return normalize_tool_version(fallback)


def resolve_command_version(
    cmd: Sequence[str],
    *,
    fallback: str = "",
    timeout_sec: float = 3.0,
) -> str:
    """Execute a binary version command and extract the first version token."""
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
        if combined:
            match = _VERSION_TOKEN_RE.search(combined)
            if match:
                return normalize_tool_version(match.group(1))
    except Exception:
        pass
    return normalize_tool_version(fallback)


@dataclass(frozen=True)
class ScrapeRequest:
    url: str
    proxy_url: str = ""
    timeout_ms: int = DEFAULT_TIMEOUT_MS
    capture_screenshot: bool = False


@dataclass
class ScrapeResult:
    http_status: int = 0
    final_url: str = ""
    title: str = ""
    content_type: str = ""
    body_bytes: int = 0
    visible_text_sample: str = ""
    visible_text_chars: int = 0
    headers_subset: dict[str, str] = field(default_factory=dict)
    error_kind: str = ""
    error_message: str = ""
    screenshot_bytes: bytes | None = None
    screenshot_webp_b64: str = ""
    html: str = ""
    visible_text_is_rendered: bool = False


def parse_bind_addr(raw: str | None) -> tuple[str, int]:
    """Parse an ADAPTER_BIND_ADDR string like ':8090' or '127.0.0.1:8090'."""
    addr = (raw or "").strip() or DEFAULT_BIND_ADDR
    if addr.startswith("["):
        bracket_end = addr.find("]")
        if bracket_end == -1 or bracket_end + 1 >= len(addr) or addr[bracket_end + 1] != ":":
            raise ValueError(f"invalid bind address: {addr!r}")
        host = addr[1:bracket_end]
        port = int(addr[bracket_end + 2 :])
        return host, port
    if ":" not in addr:
        raise ValueError(f"invalid bind address: {addr!r}")
    host, port_str = addr.rsplit(":", 1)
    if host == "":
        host = "0.0.0.0"
    return host, int(port_str)


def parse_proxy_url(proxy_url: str) -> dict[str, str] | None:
    """Split a proxy URL into {server, username?, password?} for browser engines."""
    cleaned = (proxy_url or "").strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if not parsed.scheme or not parsed.hostname:
        return None
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    server = f"{parsed.scheme}://{host}"
    if parsed.port is not None:
        server = f"{server}:{parsed.port}"
    result: dict[str, str] = {"server": server}
    if parsed.username is not None:
        result["username"] = unquote(parsed.username)
    if parsed.password is not None:
        result["password"] = unquote(parsed.password)
    return result


def scrub_proxy_credentials(text: str, proxy_url: str = "") -> str:
    """Redact proxy credentials and any embedded URL userinfo from error text/logs."""
    if not text:
        return ""
    scrubbed = _URL_CREDENTIALS_RE.sub(r"\1<redacted>@", str(text))
    cleaned_proxy = (proxy_url or "").strip()
    if cleaned_proxy:
        safe_proxy = _URL_CREDENTIALS_RE.sub(r"\1<redacted>@", cleaned_proxy)
        scrubbed = scrubbed.replace(cleaned_proxy, safe_proxy)
        candidates: list[str] = []
        try:
            parsed = urlparse(cleaned_proxy)
            netloc = parsed.netloc
        except ValueError:
            parsed = None
            netloc = cleaned_proxy.split("://", 1)[1].split("/", 1)[0] if "://" in cleaned_proxy else ""
        if "@" in netloc:
            userinfo = netloc.rsplit("@", 1)[0]
            candidates.append(userinfo)
            candidates.append(unquote(userinfo))
            if ":" in userinfo:
                raw_u, raw_p = userinfo.split(":", 1)
                candidates.extend((raw_u, unquote(raw_u), raw_p, unquote(raw_p)))
        if parsed is not None:
            try:
                if parsed.username:
                    candidates.append(parsed.username)
                    candidates.append(unquote(parsed.username))
                if parsed.password:
                    candidates.append(parsed.password)
                    candidates.append(unquote(parsed.password))
            except ValueError:
                pass
        # Replace longest secrets first to avoid partial remnants.
        for secret in sorted({c for c in candidates if c}, key=len, reverse=True):
            scrubbed = scrubbed.replace(secret, "<redacted>")
    return scrubbed


def filter_headers_subset(
    headers: Mapping[str, Any] | Iterable[tuple[Any, Any]] | None,
    proxy_url: str = "",
) -> dict[str, str]:
    """Keep only the safe allowlisted subset of lowercased response headers."""
    if not headers:
        return {}
    items = headers.items() if isinstance(headers, Mapping) else headers
    subset: dict[str, str] = {}
    for raw_key, raw_val in items:
        if raw_key is None or raw_val is None:
            continue
        key = (
            raw_key.decode("latin-1", errors="replace")
            if isinstance(raw_key, (bytes, bytearray))
            else str(raw_key)
        ).strip().lower()
        if key not in ALLOWED_HEADERS and not any(key.startswith(p) for p in ALLOWED_HEADER_PREFIXES):
            continue
        if isinstance(raw_val, (bytes, bytearray)):
            val = raw_val.decode("latin-1", errors="replace")
        elif isinstance(raw_val, (list, tuple)):
            parts = [
                v.decode("latin-1", errors="replace") if isinstance(v, (bytes, bytearray)) else str(v)
                for v in raw_val
                if v is not None
            ]
            val = ", ".join(p.strip() for p in parts if p.strip())
        else:
            val = str(raw_val)
        val = _WHITESPACE_RE.sub(" ", val).strip()
        if not val:
            continue
        val = scrub_proxy_credentials(val, proxy_url)[:MAX_HEADER_VALUE_CHARS]
        if key in subset and subset[key] != val:
            subset[key] = f"{subset[key]}, {val}"[:MAX_HEADER_VALUE_CHARS]
        else:
            subset[key] = val
    return subset


class _MetadataHTMLParser(HTMLParser):
    def __init__(self, max_text_chars: int) -> None:
        super().__init__(convert_charrefs=True)
        self._max_text_chars = max_text_chars
        self._ignored_depth = 0
        self._in_title = False
        self._title_parts: list[str] = []
        self._text_parts: list[str] = []
        self._text_len = 0
        self._total_visible_chars = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in _IGNORED_HTML_TAGS:
            self._ignored_depth += 1
        elif tag_lower == "title" and self._ignored_depth == 0:
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in _IGNORED_HTML_TAGS and self._ignored_depth > 0:
            self._ignored_depth -= 1
        elif tag_lower == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if not data or self._ignored_depth > 0:
            return
        if self._in_title:
            if sum(len(p) for p in self._title_parts) < MAX_TITLE_CHARS * 2:
                self._title_parts.append(data)
            return
        collapsed = _WHITESPACE_RE.sub(" ", data).strip()
        if collapsed:
            if self._total_visible_chars > 0:
                self._total_visible_chars += 1
            self._total_visible_chars += len(collapsed)
        if self._text_len >= self._max_text_chars * 2:
            return
        self._text_parts.append(data)
        self._text_len += len(data)

    def result(self) -> tuple[str, str]:
        raw_title = html_lib.unescape("".join(self._title_parts))
        title = _WHITESPACE_RE.sub(" ", raw_title).strip()[:MAX_TITLE_CHARS]
        raw_text = html_lib.unescape(" ".join(self._text_parts))
        visible_text = _WHITESPACE_RE.sub(" ", raw_text).strip()[: self._max_text_chars]
        return title, visible_text

    def total_visible_chars(self) -> int:
        return self._total_visible_chars


def extract_html_metadata_with_count(
    html_text: str,
    max_text_chars: int = DEFAULT_VISIBLE_TEXT_CHARS,
) -> tuple[str, str, int]:
    """Extract collapsed <title>, truncated visible text sample, and untruncated visible char count."""
    if not html_text:
        return "", "", 0
    parser = _MetadataHTMLParser(max_text_chars=max(1, max_text_chars))
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        pass
    title, visible_text = parser.result()
    return title, visible_text, max(len(visible_text), parser.total_visible_chars())


def extract_html_metadata(
    html_text: str,
    max_text_chars: int = DEFAULT_VISIBLE_TEXT_CHARS,
) -> tuple[str, str]:
    """Extract collapsed <title> and visible body text (ignoring script/style/noscript)."""
    title, visible_text, _ = extract_html_metadata_with_count(html_text, max_text_chars=max_text_chars)
    return title, visible_text


def is_webp_bytes(raw: bytes | bytearray) -> bool:
    return len(raw) >= 12 and bytes(raw[:4]) == b"RIFF" and bytes(raw[8:12]) == b"WEBP"


def parse_webp_dimensions(raw: bytes | bytearray) -> tuple[int, int] | None:
    """Return (width, height) from a WebP VP8/VP8L/VP8X header, or None if invalid."""
    data = bytes(raw)
    if not is_webp_bytes(data) or len(data) < 30:
        return None
    chunk_id = data[12:16]
    if chunk_id == b"VP8X":
        width = 1 + (data[24] | (data[25] << 8) | (data[26] << 16))
        height = 1 + (data[27] | (data[28] << 8) | (data[29] << 16))
        return (width, height) if width > 0 and height > 0 else None
    if chunk_id == b"VP8L":
        if data[20] != 0x2F:
            return None
        bits = int.from_bytes(data[21:25], "little")
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        return (width, height) if width > 0 and height > 0 else None
    if chunk_id == b"VP8 ":
        if data[23:26] != b"\x9d\x01\x2a":
            return None
        width = int.from_bytes(data[26:28], "little") & 0x3FFF
        height = int.from_bytes(data[28:30], "little") & 0x3FFF
        return (width, height) if width > 0 and height > 0 else None
    return None


def encode_screenshot_webp_b64(
    raw_bytes: bytes | bytearray | None,
    quality: int = 75,
    target_size: tuple[int, int] = (TARGET_VIEWPORT_WIDTH, TARGET_VIEWPORT_HEIGHT),
) -> str:
    """Convert raw PNG/JPEG/WebP screenshot bytes into exact 1280x720 base64 WebP.

    Returns an empty string if input is empty, conversion fails, or dimensions
    cannot be normalized to target_size. Never raises so screenshot issues never
    fail a scrape attempt.
    """
    if not raw_bytes:
        return ""
    data = bytes(raw_bytes)
    target_w, target_h = target_size

    # Fast path when input is already exact target-sized WebP.
    if is_webp_bytes(data):
        dims = parse_webp_dimensions(data)
        if dims == (target_w, target_h):
            return base64.b64encode(data).decode("ascii")

    try:
        from PIL import Image, ImageOps  # type: ignore
    except Exception:
        return ""

    try:
        with Image.open(io.BytesIO(data)) as img:
            if img.mode not in ("RGB", "RGBA"):
                img = img.convert("RGB")
            if img.size != (target_w, target_h):
                resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.BICUBIC)
                img = ImageOps.fit(img, (target_w, target_h), method=resample)
            out = io.BytesIO()
            img.save(out, format="WEBP", quality=quality)
            encoded = out.getvalue()
            if parse_webp_dimensions(encoded) != (target_w, target_h):
                return ""
            return base64.b64encode(encoded).decode("ascii")
    except Exception:
        return ""


_URL_RE = re.compile(r'"(?:https?://(?:\\[^\r\n]|[^\\"<>\r\n]|"(?![:,}\]\)\s]|$))+)"|https?://[^\s<>]+', re.IGNORECASE)


def _strip_urls(text: str) -> str:
    """Strip http(s) URLs (including quoted URLs with literal spaces) without swallowing unclosed quotes."""
    if not text:
        return ""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i : i + 7].lower() == "http://" or text[i : i + 8].lower() == "https://":
            quoted = i > 0 and text[i - 1] == '"'
            if quoted:
                j = i
                closed_at = -1
                seen_space = False
                in_inner_quote = False
                while j < n:
                    ch = text[j]
                    if ch in ("\n", "\r", "<", ">"):
                        break
                    if ch.isspace():
                        seen_space = True
                        j += 1
                        continue
                    if ch == "\\" and j + 1 < n and text[j + 1] not in ("\n", "\r"):
                        j += 2
                        continue
                    if ch == '"':
                        if in_inner_quote:
                            in_inner_quote = False
                            j += 1
                            continue
                        if j + 1 >= n or text[j + 1].isspace() or text[j + 1] in (",", ":", ".", ";", "}", "]", ")"):
                            closed_at = j
                            break
                        if seen_space:
                            # Distinguish an unclosed URL quote followed by a separate quoted
                            # diagnostic (odd remaining quotes) from an embedded quoted query
                            # inside a closed URL (even remaining quotes).
                            rem_quotes = 0
                            k = j + 1
                            while k < n and text[k] not in ("\n", "\r", "<", ">"):
                                if text[k] == "\\" and k + 1 < n and text[k + 1] not in ("\n", "\r"):
                                    k += 2
                                    continue
                                if text[k] == '"':
                                    rem_quotes += 1
                                k += 1
                            if rem_quotes % 2 == 1:
                                break
                            in_inner_quote = True
                    j += 1
                if closed_at != -1:
                    i = closed_at
                    continue
            j = i
            while j < n and not text[j].isspace() and text[j] not in ("<", ">"):
                j += 1
            i = j
            continue
        out.append(text[i])
        i += 1
    return "".join(out)
_CHROME_PROXY_ERROR_CODES = frozenset({
    "ERR_TUNNEL_CONNECTION_FAILED",
    "ERR_PROXY_CONNECTION_FAILED",
    "ERR_SOCKS_CONNECTION_FAILED",
})
_CHROME_ERROR_CODE_DIV_RE = re.compile(
    r"""<div\b[^>]*\bclass\s*=\s*["'][^"']*\berror-code\b[^"']*["'][^>]*>\s*(ERR_[A-Z0-9_]+)\s*</div>""",
    re.IGNORECASE,
)
_CHROME_ANY_ERROR_CODE_RE = re.compile(
    r"""(?<![A-Za-z0-9_./"'-])(ERR_[A-Z0-9_]+)(?![A-Za-z0-9_./"'-])""",
    re.IGNORECASE,
)
_EXPLICIT_PROXY_ERROR_TOKENS = (
    "err_tunnel_connection_failed",
    "err_proxy_connection_failed",
    "err_socks_connection_failed",
    "connect tunnel failed",
    "tunnel connection failed",
    "proxyconnect",
    "geoiperror",
    "geotimezoneerror",
    "geoip resolution",
    "could not discover the egress ip",
    "egress ip through the proxy",
    "proxy's region",
    "proxy\u2019s region",
)


def _extract_diagnostic_text(exc: BaseException, *, strip_urls: bool = False) -> str:
    """Return lowercased primary diagnostic text without Playwright call logs (and optionally URLs)."""
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    if "\ncall log:" in msg:
        msg = msg.split("\ncall log:", 1)[0]
    if strip_urls:
        msg = _strip_urls(msg)
    return f"{name} {msg}"


def _detect_chrome_proxy_error_code(final_url: str, visible_text: str, html_text: str = "") -> str:
    """Detect Chromium's built-in chrome-error:// proxy/tunnel failure page."""
    if not (final_url or "").strip().lower().startswith("chrome-error://"):
        return ""
    if html_text:
        div_matches = _CHROME_ERROR_CODE_DIV_RE.findall(html_text)
        if div_matches:
            code = div_matches[-1].upper()
            return code if code in _CHROME_PROXY_ERROR_CODES else ""
    stripped = _strip_urls(visible_text or "")
    matches = _CHROME_ANY_ERROR_CODE_RE.findall(stripped)
    if not matches:
        return ""
    last_code = matches[-1].upper()
    return last_code if last_code in _CHROME_PROXY_ERROR_CODES else ""


def classify_error_kind(exc: BaseException) -> str:
    """Classify an exception into a normalized adapter error_kind string."""
    primary_no_urls = _extract_diagnostic_text(exc, strip_urls=True)
    if any(token in primary_no_urls for token in _EXPLICIT_PROXY_ERROR_TOKENS):
        return "proxy_error"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if "timeout" in primary_no_urls or "timed out" in primary_no_urls:
        return "timeout"
    if "proxy" in primary_no_urls or "407" in primary_no_urls or "tunnel" in primary_no_urls:
        return "proxy_error"
    if any(
        token in primary_no_urls
        for token in (
            "connection",
            "dns",
            "name or service not known",
            "err_name_not_resolved",
            "err_connection",
            "ssl",
            "tls",
            "certificate",
            "socket",
            "network",
        )
    ):
        return "network_error"
    if any(
        token in primary_no_urls
        for token in (
            "browser",
            "target closed",
            "executable",
            "crash",
            "chromium",
            "firefox",
            "cdp",
            "webdriver",
        )
    ):
        return "browser_error"
    # Fallback: if an uncategorized error references a proxy URL hostname (e.g. proxy.invalid),
    # treat it as proxy_error without matching URL paths.
    combined = _extract_diagnostic_text(exc, strip_urls=False)
    for raw_url in _URL_RE.findall(combined):
        try:
            host = (urlparse(raw_url.strip('"')).hostname or "").lower()
        except Exception:
            host = ""
        if "proxy" in host:
            return "proxy_error"
    return "scrape_error"


def _read_cgroup_bytes(path: str) -> int | None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
    except OSError:
        return None
    if not raw or raw == "max":
        return None
    try:
        val = int(raw)
    except ValueError:
        return None
    return val if val > 0 else None


def _read_process_memory_bytes() -> int:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        rss_kb = int(parts[1])
                        if rss_kb > 0:
                            return rss_kb * 1024
    except (OSError, ValueError):
        pass
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if usage > 0:
        # On Linux ru_maxrss is in KiB.
        return int(usage) * 1024
    return 1024 * 1024


class MemorySampler:
    """Periodic peak memory sampler pinned to a single measurement scope."""

    def __init__(
        self,
        cgroup_paths: Iterable[str] = DEFAULT_CGROUP_PATHS,
        interval_sec: float = DEFAULT_SAMPLE_INTERVAL_SEC,
        cgroup_scope: str = DEFAULT_MEMORY_SCOPE,
    ) -> None:
        self._cgroup_paths = tuple(cgroup_paths)
        self._interval_sec = max(0.005, float(interval_sec))
        self._cgroup_scope = cgroup_scope or DEFAULT_MEMORY_SCOPE
        self.scope: str = PROCESS_FALLBACK_SCOPE
        self._pinned_path: str | None = None
        self.peak_bytes: int = 0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _pin_scope(self) -> None:
        for path in self._cgroup_paths:
            reading = _read_cgroup_bytes(path)
            if reading is not None:
                self.scope = self._cgroup_scope
                self._pinned_path = path
                self.peak_bytes = reading
                return
        self.scope = PROCESS_FALLBACK_SCOPE
        self._pinned_path = None
        self.peak_bytes = _read_process_memory_bytes()

    def _sample_once(self) -> None:
        if self._pinned_path is not None:
            # Never mix process_fallback readings into a cgroup-pinned peak.
            reading = _read_cgroup_bytes(self._pinned_path)
            if reading is not None and reading > self.peak_bytes:
                self.peak_bytes = reading
            return
        reading = _read_process_memory_bytes()
        if reading > self.peak_bytes:
            self.peak_bytes = reading

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self._interval_sec):
            self._sample_once()

    def start(self) -> None:
        self._pin_scope()
        self._stop_event.clear()
        thread = threading.Thread(target=self._run_loop, name="cgroup-mem-sampler", daemon=True)
        try:
            thread.start()
        except (RuntimeError, OSError):
            self._thread = None
        else:
            self._thread = thread

    def stop(self) -> tuple[float, str]:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        self._sample_once()
        peak_mb = round(self.peak_bytes / (1024.0 * 1024.0), 2)
        return peak_mb, self.scope


def _validate_url(raw_url: str) -> str:
    cleaned = (raw_url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("valid http or https url is required")
    return cleaned


def _build_scrape_response(
    req: ScrapeRequest,
    raw_result: ScrapeResult | Mapping[str, Any] | None,
    timing_ms: int,
    peak_memory_mb: float,
    memory_scope: str,
    supports_screenshots: bool,
) -> dict[str, Any]:
    if isinstance(raw_result, ScrapeResult):
        res = raw_result
    elif isinstance(raw_result, Mapping):
        res = ScrapeResult(
            http_status=int(raw_result.get("http_status", 0) or 0),
            final_url=str(raw_result.get("final_url", "") or ""),
            title=str(raw_result.get("title", "") or ""),
            content_type=str(raw_result.get("content_type", "") or ""),
            body_bytes=int(raw_result.get("body_bytes", 0) or 0),
            visible_text_sample=str(raw_result.get("visible_text_sample", "") or ""),
            visible_text_chars=int(raw_result.get("visible_text_chars", 0) or 0),
            headers_subset=filter_headers_subset(raw_result.get("headers_subset"), req.proxy_url),
            error_kind=str(raw_result.get("error_kind", "") or ""),
            error_message=str(raw_result.get("error_message", "") or ""),
            screenshot_bytes=raw_result.get("screenshot_bytes"),
            screenshot_webp_b64=str(raw_result.get("screenshot_webp_b64", "") or ""),
            html=str(raw_result.get("html", "") or ""),
            visible_text_is_rendered=bool(raw_result.get("visible_text_is_rendered", False)),
        )
    else:
        res = ScrapeResult()

    title = res.title
    visible_text = res.visible_text_sample
    visible_text_chars = int(res.visible_text_chars or 0)
    if res.html and (not title or (not visible_text and not res.visible_text_is_rendered) or (visible_text_chars <= 0 and not res.visible_text_is_rendered)):
        extracted_title, extracted_text, extracted_chars = extract_html_metadata_with_count(res.html)
        if not title:
            title = extracted_title
        if not visible_text and not res.visible_text_is_rendered:
            visible_text = extracted_text
        if visible_text_chars <= 0 and not res.visible_text_is_rendered:
            visible_text_chars = extracted_chars

    title = _WHITESPACE_RE.sub(" ", title).strip()[:MAX_TITLE_CHARS]
    normalized_visible = _WHITESPACE_RE.sub(" ", visible_text).strip()
    visible_text_chars = max(visible_text_chars, len(normalized_visible))
    visible_text = normalized_visible[:DEFAULT_VISIBLE_TEXT_CHARS]

    body_bytes = int(res.body_bytes)
    if body_bytes <= 0 and res.html:
        body_bytes = len(res.html.encode("utf-8", errors="replace"))

    headers_subset = filter_headers_subset(res.headers_subset, req.proxy_url)
    content_type = (res.content_type or headers_subset.get("content-type", "")).strip()
    if content_type and "content-type" not in headers_subset:
        headers_subset["content-type"] = content_type[:MAX_HEADER_VALUE_CHARS]

    final_url = scrub_proxy_credentials((res.final_url or req.url).strip(), req.proxy_url)
    error_kind = res.error_kind
    error_message = scrub_proxy_credentials(res.error_message, req.proxy_url)
    http_status = int(res.http_status)

    if not error_kind and http_status != 407:
        chrome_proxy_code = _detect_chrome_proxy_error_code(final_url, visible_text, res.html or "")
        if chrome_proxy_code:
            http_status = 0
            title = ""
            content_type = ""
            body_bytes = 0
            visible_text = ""
            visible_text_chars = 0
            headers_subset = {}
            error_kind = "proxy_error"
            error_message = f"chrome error page: net::{chrome_proxy_code}"
            res = ScrapeResult(
                http_status=0,
                final_url=final_url,
                error_kind=error_kind,
                error_message=error_message,
            )

    payload: dict[str, Any] = {
        "http_status": http_status,
        "final_url": final_url,
        "title": title,
        "content_type": content_type,
        "body_bytes": body_bytes,
        "visible_text_sample": visible_text,
        "visible_text_chars": visible_text_chars,
        "visible_text_is_rendered": bool(res.visible_text_is_rendered),
        "headers_subset": headers_subset,
        "timing_ms": max(1, int(timing_ms)),
        "peak_memory_mb": peak_memory_mb,
        "memory_scope": memory_scope,
        "error_kind": error_kind,
        "error_message": error_message,
    }

    if req.capture_screenshot and supports_screenshots:
        raw_shot: bytes | None = res.screenshot_bytes
        if not raw_shot and res.screenshot_webp_b64.strip():
            try:
                raw_shot = base64.b64decode(res.screenshot_webp_b64.strip())
            except Exception:
                raw_shot = None
        webp_b64 = encode_screenshot_webp_b64(raw_shot) if raw_shot else ""
        if webp_b64:
            payload["screenshot_webp_b64"] = webp_b64

    return payload


class AdapterServer(ThreadingHTTPServer):
    """HTTP server enforcing concurrency=1 scrape execution and cgroup memory sampling."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        bind_addr: tuple[str, int],
        adapter_slug: str,
        scrape_fn: Callable[[ScrapeRequest], ScrapeResult | Mapping[str, Any]],
        *,
        supports_screenshots: bool = False,
        cgroup_paths: Iterable[str] = DEFAULT_CGROUP_PATHS,
        sample_interval_sec: float = DEFAULT_SAMPLE_INTERVAL_SEC,
        cgroup_scope: str = DEFAULT_MEMORY_SCOPE,
        tool_version: str | Callable[[], str] | None = None,
    ) -> None:
        self.adapter_slug = adapter_slug
        self.scrape_fn = scrape_fn
        self.supports_screenshots = supports_screenshots
        self.cgroup_paths = tuple(cgroup_paths)
        self.sample_interval_sec = sample_interval_sec
        self.cgroup_scope = cgroup_scope
        resolved_version = ""
        if callable(tool_version):
            try:
                resolved_version = normalize_tool_version(tool_version())
            except Exception:
                resolved_version = ""
        elif tool_version is not None:
            resolved_version = normalize_tool_version(tool_version)
        self.tool_version = resolved_version
        self.scrape_lock = threading.Lock()
        super().__init__(bind_addr, _AdapterRequestHandler)


class _AdapterRequestHandler(BaseHTTPRequestHandler):
    server: AdapterServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress default access logs to prevent noisy output or accidental secret logging.
        return

    def _write_json(self, status: int, payload: Mapping[str, Any]) -> None:
        body = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/healthz":
            payload: dict[str, Any] = {"status": "ok", "adapter": self.server.adapter_slug}
            if self.server.tool_version:
                payload["tool_version"] = self.server.tool_version
            self._write_json(HTTPStatus.OK, payload)
            return
        self._write_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path != "/scrape":
            self._write_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": "content-length header is required"})
            return
        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": "invalid content-length"})
            return
        if content_length < 0 or content_length > MAX_REQUEST_BODY_BYTES:
            self._write_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "request body too large"})
            return

        raw_body = self.rfile.read(content_length)
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except Exception:
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": "invalid json request body"})
            return
        if not isinstance(parsed, dict):
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": "json object request body is required"})
            return

        try:
            target_url = _validate_url(str(parsed.get("url", "")))
        except ValueError as err:
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": str(err)})
            return

        raw_timeout = parsed.get("timeout_ms", DEFAULT_TIMEOUT_MS)
        try:
            timeout_ms = int(raw_timeout)
        except (TypeError, ValueError):
            timeout_ms = DEFAULT_TIMEOUT_MS
        if timeout_ms <= 0:
            timeout_ms = DEFAULT_TIMEOUT_MS

        req = ScrapeRequest(
            url=target_url,
            proxy_url=str(parsed.get("proxy_url") or "").strip(),
            timeout_ms=timeout_ms,
            capture_screenshot=bool(parsed.get("capture_screenshot", False)),
        )

        # Enforce strict concurrency = 1 active attempt per container.
        with self.server.scrape_lock:
            start_ns = time.monotonic_ns()
            sampler = MemorySampler(
                cgroup_paths=self.server.cgroup_paths,
                interval_sec=self.server.sample_interval_sec,
                cgroup_scope=self.server.cgroup_scope,
            )
            sampler.start()
            result: ScrapeResult | Mapping[str, Any] | None = None
            caught_exc: BaseException | None = None
            try:
                result = self.server.scrape_fn(req)
            except Exception as exc:
                caught_exc = exc
            finally:
                peak_mb, scope = sampler.stop()
                timing_ms = max(1, int((time.monotonic_ns() - start_ns) // 1_000_000))

            if caught_exc is not None:
                err_kind = classify_error_kind(caught_exc)
                err_msg = scrub_proxy_credentials(
                    f"{type(caught_exc).__name__}: {caught_exc}",
                    req.proxy_url,
                )
                payload = _build_scrape_response(
                    req=req,
                    raw_result=ScrapeResult(
                        http_status=0,
                        final_url=req.url,
                        error_kind=err_kind,
                        error_message=err_msg,
                    ),
                    timing_ms=timing_ms,
                    peak_memory_mb=peak_mb,
                    memory_scope=scope,
                    supports_screenshots=self.server.supports_screenshots,
                )
            else:
                payload = _build_scrape_response(
                    req=req,
                    raw_result=result,
                    timing_ms=timing_ms,
                    peak_memory_mb=peak_mb,
                    memory_scope=scope,
                    supports_screenshots=self.server.supports_screenshots,
                )

        self._write_json(HTTPStatus.OK, payload)


def serve_adapter(
    adapter_slug: str,
    scrape_fn: Callable[[ScrapeRequest], ScrapeResult | Mapping[str, Any]],
    *,
    supports_screenshots: bool = False,
    cgroup_scope: str = DEFAULT_MEMORY_SCOPE,
    tool_version: str | Callable[[], str] | None = None,
) -> None:
    """Start the adapter HTTP server bound to ADAPTER_BIND_ADDR with clean shutdown."""
    bind_addr = parse_bind_addr(os.environ.get("ADAPTER_BIND_ADDR"))
    server = AdapterServer(
        bind_addr=bind_addr,
        adapter_slug=adapter_slug,
        scrape_fn=scrape_fn,
        supports_screenshots=supports_screenshots,
        cgroup_scope=cgroup_scope,
        tool_version=tool_version,
    )

    def _shutdown_handler(signum: int, _frame: Any) -> None:
        sys.stderr.write(f"[{adapter_slug}] received signal {signum}; shutting down\n")
        sys.stderr.flush()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    sys.stderr.write(f"[{adapter_slug}] listening on {bind_addr[0]}:{bind_addr[1]}\n")
    sys.stderr.flush()
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()


# ---------------------------------------------------------------------------
# Shared browser navigation, challenge-settle & final-response helpers
# ---------------------------------------------------------------------------

CHALLENGE_SETTLE_MAX_SEC = 18.0
_CHALLENGE_STATUSES = frozenset({202, 403, 405, 429, 503})
_CHALLENGE_HEADERS = frozenset(
    {
        "cf-mitigated",
        "x-amzn-waf-action",
        "x-datadome",
        "x-kpsdk-ct",
        "x-px-blocked",
        "x-px-captcha",
        "x-iinfo",
    }
)
_CHALLENGE_TITLE_TOKENS = (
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
)
_CHALLENGE_INTERSTITIAL_TEXT_TOKENS = (
    "click the button below to continue shopping",
    "enter the characters you see below",
)
_CHALLENGE_SPINNER_TEXT_TOKENS = (
    "client challenge",
    "verifying the device",
)
_CHALLENGE_HTML_TOKENS = (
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
)

RENDERED_SNAPSHOT_PLAYWRIGHT_JS = f"""() => {{
  const docEl = document.documentElement;
  const body = document.body;
  const hasBodyInnerText = Boolean(body && typeof body.innerText === "string");
  const normText = hasBodyInnerText ? body.innerText.replace(/\\s+/g, " ").trim() : null;
  let cpLen = 0;
  let sample = null;
  if (normText !== null) {{
    let cutIdx = normText.length;
    for (let i = 0; i < normText.length; i += 1) {{
      if (cpLen === {DEFAULT_VISIBLE_TEXT_CHARS}) {{
        cutIdx = i;
      }}
      const c = normText.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < normText.length) {{
        const n = normText.charCodeAt(i + 1);
        if (n >= 0xdc00 && n <= 0xdfff) i += 1;
      }}
      cpLen += 1;
    }}
    sample = normText.slice(0, cutIdx);
  }}
  const locHref = (window.location && typeof window.location.href === "string")
    ? window.location.href
    : "";
  return {{
    html: docEl && typeof docEl.outerHTML === "string" ? docEl.outerHTML : "",
    innerText: sample,
    innerTextLen: cpLen,
    title: typeof document.title === "string" ? document.title : "",
    url: locHref,
  }};
}}"""

RENDERED_SNAPSHOT_CDP_JS = f"""(() => {{
  const docEl = document.documentElement;
  const body = document.body;
  const hasBodyInnerText = Boolean(body && typeof body.innerText === "string");
  const normText = hasBodyInnerText ? body.innerText.replace(/\\s+/g, " ").trim() : null;
  let cpLen = 0;
  let sample = null;
  if (normText !== null) {{
    let cutIdx = normText.length;
    for (let i = 0; i < normText.length; i += 1) {{
      if (cpLen === {DEFAULT_VISIBLE_TEXT_CHARS}) {{
        cutIdx = i;
      }}
      const c = normText.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdbff && i + 1 < normText.length) {{
        const n = normText.charCodeAt(i + 1);
        if (n >= 0xdc00 && n <= 0xdfff) i += 1;
      }}
      cpLen += 1;
    }}
    sample = normText.slice(0, cutIdx);
  }}
  const locHref = (window.location && typeof window.location.href === "string")
    ? window.location.href
    : "";
  return JSON.stringify({{
    html: docEl && typeof docEl.outerHTML === "string" ? docEl.outerHTML : "",
    innerText: sample,
    innerTextLen: cpLen,
    title: typeof document.title === "string" ? document.title : "",
    url: locHref,
  }});
}})()"""


def parse_rendered_snapshot_payload(
    raw: Any,
    *,
    max_text_chars: int = DEFAULT_VISIBLE_TEXT_CHARS,
) -> dict[str, Any] | None:
    """Parse an atomic JS snapshot object (or JSON-encoded string) into normalized fields."""
    data: Any = raw
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        try:
            data = json.loads(stripped)
        except Exception:
            return None
    if not isinstance(data, Mapping):
        return None
    limit = max(1, int(max_text_chars))
    html_val = data.get("html")
    html_text = html_val if isinstance(html_val, str) else ""
    raw_inner = data.get("innerText")
    has_inner_text = isinstance(raw_inner, str)
    norm_inner = _WHITESPACE_RE.sub(" ", raw_inner).strip() if has_inner_text else ""
    inner_text = norm_inner[:limit]
    raw_inner_len = data.get("innerTextLen")
    try:
        inner_text_len = max(len(norm_inner), int(raw_inner_len or 0))
    except (TypeError, ValueError):
        inner_text_len = len(norm_inner)
    raw_title = data.get("title")
    title = _WHITESPACE_RE.sub(" ", raw_title).strip()[:MAX_TITLE_CHARS] if isinstance(raw_title, str) else ""
    raw_url = data.get("url")
    url = raw_url.strip() if isinstance(raw_url, str) else ""
    # Never trust a page-evaluated chrome-error:// URL; only browser-protocol metadata may assert it.
    if url.lower().startswith("chrome-error://"):
        url = ""
    return {
        "html": html_text,
        "inner_text": inner_text,
        "inner_text_len": inner_text_len,
        "has_inner_text": has_inner_text,
        "title": title,
        "url": url,
    }


def init_cdp_nav_state(main_frame_id: str = "") -> dict[str, Any]:
    """Create a main-frame CDP navigation state dictionary shared by CDP adapters."""
    return {
        "status": 0,
        "headers": {},
        "url": "",
        "main_frame_id": str(main_frame_id or ""),
        "nav_seq": 0,
        "response_loader_id": "",
        "doc_responses_by_loader": {},
        "doc_responses_by_url": {},
        "frame_navigated_seen": False,
    }


def record_cdp_document_response(
    state: dict[str, Any],
    *,
    status: int,
    headers: Mapping[str, Any] | None,
    url: str,
    loader_id: str = "",
    frame_id: str = "",
) -> bool:
    """Record a main-frame Document Network.responseReceived event."""
    fid = str(frame_id or "")
    main_fid = str(state.get("main_frame_id") or "")
    if main_fid:
        if fid and fid != main_fid:
            return False
    elif fid:
        state["main_frame_id"] = fid
    if status <= 0:
        return False
    hdrs = dict(headers) if isinstance(headers, Mapping) else {}
    lid = str(loader_id or "").strip()
    resp_url = str(url or "").strip()
    state["status"] = int(status)
    state["headers"] = hdrs
    state["response_loader_id"] = lid
    if resp_url:
        state["url"] = resp_url
        state.setdefault("doc_responses_by_url", {})[resp_url] = (int(status), dict(hdrs))
    if lid:
        state.setdefault("doc_responses_by_loader", {})[lid] = (int(status), dict(hdrs))
    state["nav_seq"] = int(state.get("nav_seq") or 0) + 1
    return True


def record_cdp_frame_navigated(
    state: dict[str, Any],
    *,
    url: str,
    loader_id: str = "",
    frame_id: str = "",
    parent_id: str = "",
    nav_type: str = "",
) -> bool:
    """Record a main-frame Page.frameNavigated event (including chrome-error:// and BFCache)."""
    if str(parent_id or ""):
        return False
    fid = str(frame_id or "")
    main_fid = str(state.get("main_frame_id") or "")
    if fid and not main_fid:
        state["main_frame_id"] = fid
        main_fid = fid
    if main_fid and fid and fid != main_fid:
        return False

    state["frame_navigated_seen"] = True
    nav_url = str(url or "").strip()
    lid = str(loader_id or "").strip()
    cur_url = str(state.get("url") or "")
    was_chrome_error = cur_url.lower().startswith("chrome-error://")
    if nav_url.lower().startswith("chrome-error://"):
        state["url"] = nav_url
        state["status"] = 0
        state["headers"] = {}
        state["response_loader_id"] = lid
        state["nav_seq"] = int(state.get("nav_seq") or 0) + 1
        return True
    if nav_url and (nav_url != "about:blank" or was_chrome_error):
        changed = nav_url != cur_url
        state["url"] = nav_url
        is_bfcache = str(nav_type or "") == "BackForwardCacheRestore"
        cur_loader = str(state.get("response_loader_id") or "")
        loader_changed = bool(lid and lid != cur_loader)
        if is_bfcache or was_chrome_error or loader_changed:
            by_loader = state.setdefault("doc_responses_by_loader", {})
            by_url = state.setdefault("doc_responses_by_url", {})
            cached = by_loader.get(lid) if lid else None
            if cached is None and not lid:
                cached = by_url.get(nav_url)
            if cached is not None:
                state["status"] = int(cached[0])
                state["headers"] = dict(cached[1])
                state["response_loader_id"] = lid
            elif is_bfcache or loader_changed:
                state["status"] = 0
                state["headers"] = {}
                state["response_loader_id"] = lid
        if changed or was_chrome_error or is_bfcache or loader_changed:
            state["nav_seq"] = int(state.get("nav_seq") or 0) + 1
        return True
    return False


def record_cdp_same_document_nav(
    state: dict[str, Any],
    *,
    url: str,
    frame_id: str = "",
) -> bool:
    """Record a main-frame Page.navigatedWithinDocument event."""
    fid = str(frame_id or "")
    main_fid = str(state.get("main_frame_id") or "")
    if main_fid and fid and fid != main_fid:
        return False
    nav_url = str(url or "").strip()
    if not nav_url or nav_url == "about:blank" or nav_url.lower().startswith("chrome-error://"):
        return False
    if nav_url != str(state.get("url") or ""):
        state["url"] = nav_url
        status = int(state.get("status") or 0)
        if status > 0:
            state.setdefault("doc_responses_by_url", {})[nav_url] = (status, dict(state.get("headers") or {}))
        state["nav_seq"] = int(state.get("nav_seq") or 0) + 1
        return True
    return False


def select_cdp_final_url(cdp_url: str, cur_url: str, req_url: str) -> str:
    """Select authoritative final_url giving trusted browser-protocol chrome-error:// precedence."""
    trusted = str(cdp_url or "").strip()
    evaluated = str(cur_url or "").strip()
    if trusted.lower().startswith("chrome-error://"):
        return trusted
    if evaluated and evaluated != "about:blank" and not evaluated.lower().startswith("chrome-error://"):
        return evaluated
    return trusted or req_url


def is_navigation_in_flight_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return (
        "page is navigating" in msg
        or "execution context was destroyed" in msg
        or "because the page is navigating" in msg
        or "navigating and changing the content" in msg
    )


def is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    name = type(exc).__name__.lower()
    msg = str(exc).lower()
    return "timeout" in name or "timeout" in msg or "timed out" in msg


def looks_like_challenge(
    http_status: int,
    headers: Mapping[str, Any] | None,
    title: str,
    html_text: str,
    rendered_text: str | None = None,
) -> bool:
    """Return True when the current document appears to be an active anti-bot
    challenge or interstitial that may auto-reload/redirect after JS completes."""
    lower_title = (title or "").strip().lower()
    if lower_title and any(tok in lower_title for tok in _CHALLENGE_TITLE_TOKENS):
        return True

    sample_html = (html_text or "")[:32768].lower()
    if any(tok in sample_html for tok in _CHALLENGE_HTML_TOKENS):
        # Avoid stalling on a massive fully-loaded real page that happens to include a
        # passive captcha script tag (e.g., Turnstile/DataDome sensor on a product page).
        if http_status in _CHALLENGE_STATUSES or len(html_text or "") < 40000:
            return True

    norm_headers = {
        str(k).strip().lower(): str(v).strip().lower()
        for k, v in (headers.items() if isinstance(headers, Mapping) else ())
        if k is not None and v is not None
    }
    has_waf_header = any(
        k in _CHALLENGE_HEADERS or k.startswith("x-kpsdk-")
        for k in norm_headers
    )

    is_challenge_status = http_status in _CHALLENGE_STATUSES
    rendered_text_available = rendered_text is not None
    if rendered_text_available:
        visible = _WHITESPACE_RE.sub(" ", rendered_text).strip()[:2000]
    else:
        _, visible = extract_html_metadata(html_text[:65536] if html_text else "", max_text_chars=2000)
    lower_visible = visible.lower()

    # Evaluate challenge phrase tokens strictly against rendered visible text when
    # available (never hidden DOM elements) and gate them to challenge-sized pages
    # so genuine HTTP 200 pages/articles never stall in the settle loop.
    if any(tok in lower_visible for tok in _CHALLENGE_INTERSTITIAL_TEXT_TOKENS):
        if len(lower_visible) < 600 or (is_challenge_status and len(lower_visible) < 1200):
            return True

    if any(
        tok in lower_visible or (lower_title and tok in lower_title)
        for tok in _CHALLENGE_SPINNER_TEXT_TOKENS
    ):
        if len(lower_visible) < 600 or (is_challenge_status and len(lower_visible) < 1200):
            return True

    if is_challenge_status:
        if has_waf_header or len(visible) < 250 or len(html_text or "") < 20000:
            return True

    # Mid-challenge / JS-redirect blank or near-empty body.
    if len(html_text or "") < 12000 and len(visible) < 40:
        return True

    return False


def attach_main_frame_response_tracker(page: Any) -> dict[str, Any]:
    """Register a main-frame navigation response listener BEFORE goto() so
    http_status and headers always reflect the FINAL landed document response."""
    state: dict[str, Any] = {
        "status": 0,
        "headers": {},
        "url": "",
        "nav_seq": 0,
    }

    def _on_response(resp: Any) -> None:
        try:
            frame = getattr(resp, "frame", None)
            main_frame = getattr(page, "main_frame", None)
            if main_frame is not None and frame is not None and frame != main_frame:
                return
            request = getattr(resp, "request", None)
            if request is not None:
                is_nav = getattr(request, "is_navigation_request", None)
                if callable(is_nav) and not is_nav():
                    return
            status = int(getattr(resp, "status", 0) or 0)
            if status > 0:
                state["status"] = status
                raw_headers = getattr(resp, "headers", None)
                state["headers"] = dict(raw_headers) if isinstance(raw_headers, Mapping) else {}
                state["url"] = str(getattr(resp, "url", "") or "")
                state["nav_seq"] = int(state["nav_seq"]) + 1
        except Exception:
            pass

    if hasattr(page, "on"):
        page.on("response", _on_response)
    return state


def safe_page_content_sync(page: Any, *, retries: int = 3, deadline: float | None = None) -> str:
    """Read page.content() with bounded retries if a navigation/challenge redirect is in flight."""
    last_exc: BaseException | None = None
    for attempt in range(max(1, retries)):
        if deadline is not None:
            rem_ms = int((deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                if last_exc is not None:
                    raise last_exc
                raise TimeoutError("page.content exceeded scrape deadline")
            if hasattr(page, "set_default_timeout"):
                try:
                    page.set_default_timeout(rem_ms)
                except Exception:
                    pass
        try:
            return str(page.content() or "")
        except Exception as exc:
            last_exc = exc
            if not is_navigation_in_flight_error(exc) or attempt + 1 >= retries:
                raise
            if deadline is not None and time.monotonic() >= deadline:
                raise
            rem_ms = 2000 if deadline is None else min(2000, int((deadline - time.monotonic()) * 1000))
            if rem_ms > 0:
                try:
                    page.wait_for_load_state("load", timeout=rem_ms)
                except Exception:
                    pass
            if deadline is not None and time.monotonic() >= deadline:
                continue
            sleep_ms = 300 if deadline is None else max(0, min(300, int((deadline - time.monotonic()) * 1000)))
            if sleep_ms > 0:
                try:
                    page.wait_for_timeout(sleep_ms)
                except Exception:
                    time.sleep(sleep_ms / 1000.0)
    if last_exc is not None:
        raise last_exc
    return ""


def _compute_goto_timeout_ms(hard_deadline: float, timeout_sec: float) -> int:
    """Compute a navigation timeout that reserves capture budget inside hard_deadline."""
    rem_ms = int((hard_deadline - time.monotonic()) * 1000)
    if rem_ms <= 0:
        return 0
    reserve_ms = min(4000, max(1500, int(timeout_sec * 1000 * 0.15)))
    if rem_ms > reserve_ms + 500:
        return rem_ms - reserve_ms
    return max(1, min(rem_ms, rem_ms // 2 if rem_ms >= 2 else rem_ms))


def _iter_tagged_pids(worker_tag: str, *, deadline: float | None = None) -> Iterable[int]:
    """Yield PIDs (excluding current process) carrying PROXIER_WORKER_TAG=<worker_tag>."""
    if not worker_tag or not os.path.isdir("/proc"):
        return
    needle = f"PROXIER_WORKER_TAG={worker_tag}".encode("ascii")
    self_pid = os.getpid()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return
    for entry in entries:
        if deadline is not None and time.monotonic() >= deadline:
            return
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == self_pid or pid <= 1:
            continue
        try:
            with open(f"/proc/{pid}/environ", "rb") as fh:
                raw = fh.read()
            if needle in raw.split(b"\x00"):
                yield pid
        except OSError:
            continue


def _find_tagged_pids(worker_tag: str, *, deadline: float | None = None) -> list[int]:
    """Return PIDs (excluding current process) carrying PROXIER_WORKER_TAG=<worker_tag>."""
    return list(_iter_tagged_pids(worker_tag, deadline=deadline))


def _wait_child_without_reaping(pid: int, timeout_sec: float) -> bool:
    """Wait up to timeout_sec for child exit WITHOUT reaping it (keeps PGID pinned)."""
    deadline = time.monotonic() + max(0.0, timeout_sec)
    while True:
        try:
            info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            if info is not None:
                return True
        except ChildProcessError:
            return True
        rem = deadline - time.monotonic()
        if rem <= 0:
            return False
        time.sleep(min(0.05, rem))


_UNREAPED_PROCS_LOCK = threading.Lock()
_UNREAPED_PROCS: list[subprocess.Popen[Any]] = []


def _track_unreaped_proc(proc: subprocess.Popen[Any]) -> None:
    """Retain ownership of a child whose bounded wait timed out so later passes reap it."""
    if proc.returncode is not None:
        return
    with _UNREAPED_PROCS_LOCK:
        if all(existing is not proc for existing in _UNREAPED_PROCS):
            _UNREAPED_PROCS.append(proc)


def _reap_pending_procs() -> None:
    """Non-blockingly reap any previously timed-out child leaders that have since exited."""
    with _UNREAPED_PROCS_LOCK:
        if not _UNREAPED_PROCS:
            return
        remaining: list[subprocess.Popen[Any]] = []
        for proc in _UNREAPED_PROCS:
            try:
                if proc.poll() is None:
                    remaining.append(proc)
            except ChildProcessError:
                pass
            except Exception:
                if getattr(proc, "returncode", None) is None:
                    remaining.append(proc)
        _UNREAPED_PROCS[:] = remaining


def _terminate_process_group(
    proc: subprocess.Popen[Any],
    *,
    worker_tag: str = "",
    already_exited: bool = False,
    term_wait_sec: float = 0.8,
    hard_stop: float | None = None,
) -> None:
    """Terminate and SIGKILL a worker's process group AND any setsid() descendants.

    Keeping the leader unreaped (zombie) until after SIGKILL pins the PGID against
    reuse, while scanning /proc/<pid>/environ for PROXIER_WORKER_TAG catches
    browser grandchildren (such as Chromium launched with setsid()) that moved
    into a new process group or session. When hard_stop is provided, remaining
    wait before SIGKILL is recomputed after scanning so SIGKILL fires at or
    before hard_stop for both the process group and detached descendants.
    """
    pgid = proc.pid
    if pgid <= 0:
        return
    killpg_lock = threading.Lock()
    killpg_done = False

    def _sigkill_pgid_once() -> None:
        nonlocal killpg_done
        with killpg_lock:
            if killpg_done:
                return
            killpg_done = True
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except Exception:
                pass

    hard_timer: threading.Timer | None = None
    pid_exhausted = False
    if hard_stop is not None and proc.returncode is None and not already_exited:
        timer = threading.Timer(max(0.0, hard_stop - time.monotonic()), _sigkill_pgid_once)
        timer.daemon = True
        try:
            timer.start()
        except (RuntimeError, OSError):
            # Container PID/thread limit is exhausted: skip graceful SIGTERM wait
            # and escalate straight to SIGKILL so browser PIDs are reclaimed immediately.
            pid_exhausted = True
        else:
            hard_timer = timer

    emergency_floor = 0.5 if pid_exhausted else (0.15 if already_exited else 0.0)
    kill_deadline = (
        max(hard_stop, time.monotonic() + emergency_floor)
        if emergency_floor > 0.0 and hard_stop is not None
        else hard_stop
    )

    try:
        if proc.returncode is None:
            known_tagged: list[int] = []
            if not already_exited and not pid_exhausted:
                try:
                    os.killpg(pgid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                except Exception:
                    pass
                scan_t0 = time.monotonic()
                known_tagged = _find_tagged_pids(worker_tag, deadline=hard_stop)
                scan_cost = max(0.05, time.monotonic() - scan_t0)
                for pid in known_tagged:
                    if hard_stop is not None and time.monotonic() >= hard_stop:
                        break
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
                # Reserve full observed scan cost before hard_stop so the final
                # scan and SIGKILL delivery finish at or before hard_stop.
                wait_sec = (
                    max(0.0, (hard_stop - scan_cost) - time.monotonic())
                    if hard_stop is not None
                    else max(0.0, term_wait_sec)
                )
                if wait_sec > 0:
                    _wait_child_without_reaping(pgid, wait_sec)
            if hard_timer is not None:
                hard_timer.cancel()
            _sigkill_pgid_once()
            # Signal already-identified detached children immediately before rescanning.
            already_killed: set[int] = set()
            for pid in known_tagged:
                already_killed.add(pid)
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            # Rescan within kill_deadline and signal any newly spawned detached children immediately.
            for pid in _iter_tagged_pids(worker_tag, deadline=kill_deadline):
                if pid in already_killed:
                    continue
                already_killed.add(pid)
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
    finally:
        if hard_timer is not None:
            hard_timer.cancel()
        with killpg_lock:
            killpg_done = True
        reap_floor = 0.5 if pid_exhausted else 0.05
        reap_timeout = (
            max(reap_floor, min(1.5, hard_stop - time.monotonic()))
            if hard_stop is not None
            else 1.5
        )
        try:
            proc.wait(timeout=reap_timeout)
        except Exception:
            pass
        if proc.returncode is None:
            try:
                if proc.poll() is None:
                    _track_unreaped_proc(proc)
            except Exception:
                _track_unreaped_proc(proc)
        _reap_pending_procs()
    straggler_deadline = (
        max(hard_stop, time.monotonic() + emergency_floor)
        if emergency_floor > 0.0 and hard_stop is not None
        else hard_stop
    )
    max_straggler_passes = 5 if pid_exhausted else 2
    straggler_sleep = 0.05 if pid_exhausted else 0.02
    if worker_tag and (straggler_deadline is None or time.monotonic() < straggler_deadline):
        for attempt in range(max_straggler_passes):
            if straggler_deadline is not None and time.monotonic() >= straggler_deadline:
                break
            stragglers = _find_tagged_pids(worker_tag, deadline=straggler_deadline)
            if not stragglers:
                break
            for pid in stragglers:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
            if attempt + 1 < max_straggler_passes:
                sleep_sec = (
                    straggler_sleep
                    if straggler_deadline is None
                    else max(0.0, min(straggler_sleep, straggler_deadline - time.monotonic()))
                )
                if sleep_sec > 0:
                    time.sleep(sleep_sec)


def run_scrape_in_subprocess(
    script_path: str,
    req: ScrapeRequest,
    *,
    adapter_slug: str = "adapter",
    grace_sec: float = 8.0,
    extra_env: Mapping[str, str] | None = None,
) -> ScrapeResult:
    """Execute an adapter's --worker entrypoint in an isolated session process group.

    Guarantees that any hung browser launch, navigation, or teardown (including
    detached setsid() browser children) is killed unconditionally within
    timeout_ms + grace_sec, preventing a stalled target from deadlocking the mutex.
    """
    _reap_pending_procs()
    total_budget = max(0.05, req.timeout_ms / 1000.0) + max(0.2, float(grace_sec))
    hard_stop = time.monotonic() + total_budget
    term_reserve_sec = min(0.8, max(0.05, float(grace_sec) * 0.25))
    worker_tag = uuid.uuid4().hex
    child_env = dict(os.environ)
    if extra_env:
        for k, v in extra_env.items():
            child_env[str(k)] = str(v)
    child_env["PROXIER_WORKER_TAG"] = worker_tag
    with tempfile.TemporaryDirectory(prefix=f"{adapter_slug}-worker-") as tmpdir:
        in_path = os.path.join(tmpdir, "req.json")
        out_path = os.path.join(tmpdir, "res.json")
        err_path = os.path.join(tmpdir, "stderr.log")
        req_payload = {
            "url": req.url,
            "proxy_url": req.proxy_url,
            "timeout_ms": req.timeout_ms,
            "capture_screenshot": req.capture_screenshot,
        }
        fd = os.open(in_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(req_payload, fh)
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

        cmd = [sys.executable, script_path, "--worker", "--in", in_path, "--out", out_path]
        timed_out = False
        returncode: int | None = None
        err_fd = os.open(err_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(err_fd, "wb") as err_fh:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err_fh,
                env=child_env,
                start_new_session=True,
                close_fds=True,
            )
            exited = False
            try:
                wait_budget = max(0.0, (hard_stop - term_reserve_sec) - time.monotonic())
                exited = _wait_child_without_reaping(proc.pid, wait_budget)
                if not exited:
                    timed_out = True
            finally:
                _terminate_process_group(
                    proc,
                    worker_tag=worker_tag,
                    already_exited=exited,
                    hard_stop=hard_stop,
                )
                returncode = proc.returncode

        if timed_out:
            raise TimeoutError(f"{adapter_slug} worker exceeded timeout_ms={req.timeout_ms}")

        if os.path.exists(out_path):
            try:
                with open(out_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception as exc:
                raise RuntimeError(
                    scrub_proxy_credentials(
                        f"{adapter_slug} worker produced invalid result JSON: {exc}",
                        req.proxy_url,
                    )
                ) from exc
            if isinstance(data, dict) and data.get("ok") is True and isinstance(data.get("result"), dict):
                r = data["result"]
                shot_b64 = str(r.get("screenshot_bytes_b64") or "")
                shot_bytes = base64.b64decode(shot_b64) if shot_b64 else None
                raw_headers = r.get("headers_subset")
                headers_subset = (
                    {str(k): str(v) for k, v in raw_headers.items()}
                    if isinstance(raw_headers, Mapping)
                    else {}
                )
                return ScrapeResult(
                    http_status=int(r.get("http_status") or 0),
                    final_url=str(r.get("final_url") or ""),
                    title=str(r.get("title") or ""),
                    content_type=str(r.get("content_type") or ""),
                    body_bytes=int(r.get("body_bytes") or 0),
                    visible_text_sample=str(r.get("visible_text_sample") or ""),
                    visible_text_chars=int(r.get("visible_text_chars") or 0),
                    headers_subset=headers_subset,
                    error_kind=str(r.get("error_kind") or ""),
                    error_message=scrub_proxy_credentials(str(r.get("error_message") or ""), req.proxy_url),
                    screenshot_bytes=shot_bytes,
                    screenshot_webp_b64=str(r.get("screenshot_webp_b64") or ""),
                    html=str(r.get("html") or ""),
                    visible_text_is_rendered=bool(r.get("visible_text_is_rendered", False)),
                )
            if isinstance(data, dict) and data.get("ok") is False:
                err_kind = str(data.get("error_kind") or "scrape_error")
                err_msg = scrub_proxy_credentials(
                    str(data.get("error_message") or f"{adapter_slug} worker failed"),
                    req.proxy_url,
                )
                if err_kind == "timeout":
                    raise TimeoutError(err_msg)
                return ScrapeResult(
                    http_status=0,
                    final_url=req.url,
                    error_kind=err_kind,
                    error_message=err_msg,
                )

        # Keep raw worker stderr out of scrape responses so truncated tracebacks
        # can never leak partial proxy credentials.
        raise RuntimeError(f"{adapter_slug} worker exited unexpectedly (exit_code={returncode})")


def run_worker_cli(worker_fn: Callable[[ScrapeRequest], ScrapeResult], argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint paired with run_scrape_in_subprocess (--worker --in X --out Y)."""
    args = list(sys.argv[1:] if argv is None else argv)
    in_path = ""
    out_path = ""
    i = 0
    while i < len(args):
        if args[i] == "--in" and i + 1 < len(args):
            in_path = args[i + 1]
            i += 2
        elif args[i] == "--out" and i + 1 < len(args):
            out_path = args[i + 1]
            i += 2
        else:
            i += 1
    if not in_path or not out_path:
        sys.stderr.write("worker requires --in and --out paths\n")
        return 2

    with open(in_path, "r", encoding="utf-8") as fh:
        raw_req = json.load(fh)
    req = ScrapeRequest(
        url=str(raw_req.get("url") or ""),
        proxy_url=str(raw_req.get("proxy_url") or ""),
        timeout_ms=int(raw_req.get("timeout_ms") or DEFAULT_TIMEOUT_MS),
        capture_screenshot=bool(raw_req.get("capture_screenshot", False)),
    )

    try:
        res = worker_fn(req)
        payload: dict[str, Any] = {
            "ok": True,
            "result": {
                "http_status": int(res.http_status or 0),
                "final_url": str(res.final_url or ""),
                "title": str(res.title or ""),
                "content_type": str(res.content_type or ""),
                "body_bytes": int(res.body_bytes or 0),
                "visible_text_sample": str(res.visible_text_sample or ""),
                "visible_text_chars": int(res.visible_text_chars or 0),
                "headers_subset": dict(res.headers_subset or {}),
                "error_kind": str(res.error_kind or ""),
                "error_message": scrub_proxy_credentials(str(res.error_message or ""), req.proxy_url),
                "screenshot_bytes_b64": (
                    base64.b64encode(res.screenshot_bytes).decode("ascii")
                    if res.screenshot_bytes
                    else ""
                ),
                "screenshot_webp_b64": str(res.screenshot_webp_b64 or ""),
                "html": str(res.html or ""),
                "visible_text_is_rendered": bool(res.visible_text_is_rendered),
            },
        }
    except Exception as exc:
        payload = {
            "ok": False,
            "error_kind": classify_error_kind(exc),
            "error_message": scrub_proxy_credentials(
                f"{type(exc).__name__}: {exc}",
                req.proxy_url,
            ),
        }

    tmp_out = f"{out_path}.tmp"
    fd = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp_out, out_path)
    return 0


async def safe_page_content_async(page: Any, *, retries: int = 3, deadline: float | None = None) -> str:
    """Async counterpart to safe_page_content_sync."""
    import asyncio

    last_exc: BaseException | None = None
    for attempt in range(max(1, retries)):
        try:
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    if last_exc is not None:
                        raise last_exc
                    raise TimeoutError("page.content exceeded scrape deadline")
                return str(await asyncio.wait_for(page.content(), timeout=rem) or "")
            return str(await page.content() or "")
        except Exception as exc:
            last_exc = exc
            if not is_navigation_in_flight_error(exc) or attempt + 1 >= retries:
                raise
            if deadline is not None and time.monotonic() >= deadline:
                raise
            rem_ms = 2000 if deadline is None else min(2000, int((deadline - time.monotonic()) * 1000))
            if rem_ms > 0:
                try:
                    await page.wait_for_load_state("load", timeout=rem_ms)
                except Exception:
                    pass
            if deadline is not None and time.monotonic() >= deadline:
                continue
            sleep_ms = 300 if deadline is None else max(0, min(300, int((deadline - time.monotonic()) * 1000)))
            if sleep_ms > 0:
                try:
                    await page.wait_for_timeout(sleep_ms)
                except Exception:
                    await asyncio.sleep(sleep_ms / 1000.0)
    if last_exc is not None:
        raise last_exc
    return ""


def _resolve_response_meta(
    tracker: Mapping[str, Any],
    initial_response: Any,
) -> tuple[int, dict[str, Any]]:
    status = int(tracker.get("status") or 0)
    headers = tracker.get("headers") or {}
    if status <= 0 and initial_response is not None:
        try:
            status = int(getattr(initial_response, "status", 0) or 0)
            raw_h = getattr(initial_response, "headers", None)
            if isinstance(raw_h, Mapping):
                headers = dict(raw_h)
        except Exception:
            pass
    return status, dict(headers) if isinstance(headers, Mapping) else {}


def _read_page_url_safe(page: Any) -> str:
    try:
        raw = getattr(page, "url", "")
        if callable(raw):
            raw = raw()
        return str(raw or "")
    except Exception:
        return ""


def read_rendered_snapshot_sync(
    page: Any,
    *,
    deadline: float | None = None,
    retries: int = 3,
    fallback_html: str = "",
    allow_content_fallback: bool = True,
    max_text_chars: int = DEFAULT_VISIBLE_TEXT_CHARS,
) -> dict[str, Any]:
    """Capture an atomic post-settle DOM/innerText/title/URL snapshot within deadline."""
    limit = max(1, int(max_text_chars))
    max_attempts = max(1, int(retries))

    # Sync Playwright page.evaluate() ignores set_default_timeout, so strictly check
    # remaining budget against a safe floor before initiating each read or retry.
    min_sync_budget_ms = 250

    if hasattr(page, "evaluate") and callable(getattr(page, "evaluate", None)):
        for attempt in range(max_attempts):
            if deadline is not None:
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= min_sync_budget_ms:
                    break
            try:
                raw = page.evaluate(RENDERED_SNAPSHOT_PLAYWRIGHT_JS)
                parsed = parse_rendered_snapshot_payload(raw, max_text_chars=limit)
                if parsed is not None:
                    html_val = parsed["html"]
                    if not html_val and allow_content_fallback and hasattr(page, "content"):
                        if deadline is None or int((deadline - time.monotonic()) * 1000) > min_sync_budget_ms:
                            try:
                                html_val = safe_page_content_sync(page, retries=1, deadline=deadline)
                            except Exception:
                                html_val = fallback_html
                    if not html_val and fallback_html:
                        html_val = fallback_html
                    trusted_url = _read_page_url_safe(page)
                    parsed_url = parsed["url"]
                    if trusted_url.lower().startswith("chrome-error://"):
                        url_val = trusted_url
                    elif parsed_url and not parsed_url.lower().startswith("chrome-error://"):
                        url_val = parsed_url
                    else:
                        url_val = trusted_url
                    return {
                        "html": html_val,
                        "inner_text": parsed["inner_text"],
                        "inner_text_len": parsed["inner_text_len"],
                        "has_inner_text": parsed["has_inner_text"],
                        "title": parsed["title"],
                        "url": url_val,
                        "from_eval": True,
                    }
                break
            except Exception as exc:
                if (
                    is_navigation_in_flight_error(exc)
                    and attempt + 1 < max_attempts
                    and (deadline is None or int((deadline - time.monotonic()) * 1000) > min_sync_budget_ms)
                ):
                    load_ms = 2000 if deadline is None else min(2000, int((deadline - time.monotonic()) * 1000))
                    if load_ms > min_sync_budget_ms and hasattr(page, "wait_for_load_state"):
                        try:
                            page.wait_for_load_state("load", timeout=load_ms)
                        except Exception:
                            pass
                    sleep_ms = 250 if deadline is None else max(0, min(250, int((deadline - time.monotonic()) * 1000)))
                    if sleep_ms > min_sync_budget_ms:
                        try:
                            page.wait_for_timeout(sleep_ms)
                        except Exception:
                            time.sleep(sleep_ms / 1000.0)
                    continue
                break

    if fallback_html and not allow_content_fallback:
        html_text = fallback_html
    elif hasattr(page, "content"):
        if deadline is not None and int((deadline - time.monotonic()) * 1000) <= min_sync_budget_ms:
            if fallback_html:
                html_text = fallback_html
            else:
                raise TimeoutError("read_rendered_snapshot_sync exceeded scrape deadline")
        else:
            try:
                html_text = safe_page_content_sync(page, retries=retries, deadline=deadline)
            except Exception:
                if fallback_html:
                    html_text = fallback_html
                else:
                    raise
    else:
        html_text = fallback_html

    title = ""
    if hasattr(page, "title"):
        title_rem_ms = 2000 if deadline is None else int((deadline - time.monotonic()) * 1000)
        if title_rem_ms > min_sync_budget_ms:
            title_budget = min(2000, title_rem_ms)
            if hasattr(page, "set_default_timeout"):
                try:
                    page.set_default_timeout(title_budget)
                except Exception:
                    pass
            try:
                title = str(page.title() or "")
            except Exception:
                title = ""

    return {
        "html": html_text,
        "inner_text": "",
        "inner_text_len": 0,
        "has_inner_text": False,
        "title": _WHITESPACE_RE.sub(" ", title).strip()[:MAX_TITLE_CHARS],
        "url": _read_page_url_safe(page),
        "from_eval": False,
    }


async def read_rendered_snapshot_async(
    page: Any,
    *,
    deadline: float | None = None,
    retries: int = 3,
    fallback_html: str = "",
    allow_content_fallback: bool = True,
    max_text_chars: int = DEFAULT_VISIBLE_TEXT_CHARS,
) -> dict[str, Any]:
    """Async counterpart to read_rendered_snapshot_sync."""
    import asyncio

    limit = max(1, int(max_text_chars))
    max_attempts = max(1, int(retries))

    if hasattr(page, "evaluate") and callable(getattr(page, "evaluate", None)):
        for attempt in range(max_attempts):
            if deadline is not None and time.monotonic() >= deadline:
                break
            try:
                if deadline is not None:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    raw = await asyncio.wait_for(
                        page.evaluate(RENDERED_SNAPSHOT_PLAYWRIGHT_JS),
                        timeout=min(5.0, rem),
                    )
                else:
                    raw = await page.evaluate(RENDERED_SNAPSHOT_PLAYWRIGHT_JS)
                parsed = parse_rendered_snapshot_payload(raw, max_text_chars=limit)
                if parsed is not None:
                    html_val = parsed["html"]
                    if not html_val and allow_content_fallback and hasattr(page, "content"):
                        if deadline is None or time.monotonic() < deadline:
                            try:
                                html_val = await safe_page_content_async(page, retries=1, deadline=deadline)
                            except Exception:
                                html_val = fallback_html
                    if not html_val and fallback_html:
                        html_val = fallback_html
                    trusted_url = _read_page_url_safe(page)
                    parsed_url = parsed["url"]
                    if trusted_url.lower().startswith("chrome-error://"):
                        url_val = trusted_url
                    elif parsed_url and not parsed_url.lower().startswith("chrome-error://"):
                        url_val = parsed_url
                    else:
                        url_val = trusted_url
                    return {
                        "html": html_val,
                        "inner_text": parsed["inner_text"],
                        "inner_text_len": parsed["inner_text_len"],
                        "has_inner_text": parsed["has_inner_text"],
                        "title": parsed["title"],
                        "url": url_val,
                        "from_eval": True,
                    }
                break
            except Exception as exc:
                if (
                    is_navigation_in_flight_error(exc)
                    and attempt + 1 < max_attempts
                    and (deadline is None or time.monotonic() < deadline)
                ):
                    load_ms = 2000 if deadline is None else min(2000, int((deadline - time.monotonic()) * 1000))
                    if load_ms > 0 and hasattr(page, "wait_for_load_state"):
                        try:
                            await page.wait_for_load_state("load", timeout=load_ms)
                        except Exception:
                            pass
                    sleep_ms = 250 if deadline is None else max(0, min(250, int((deadline - time.monotonic()) * 1000)))
                    if sleep_ms > 0:
                        try:
                            await page.wait_for_timeout(sleep_ms)
                        except Exception:
                            await asyncio.sleep(sleep_ms / 1000.0)
                    continue
                break

    if fallback_html and not allow_content_fallback:
        html_text = fallback_html
    elif hasattr(page, "content"):
        try:
            html_text = await safe_page_content_async(page, retries=retries, deadline=deadline)
        except Exception:
            if fallback_html:
                html_text = fallback_html
            else:
                raise
    else:
        html_text = fallback_html

    title = ""
    if hasattr(page, "title"):
        title_rem = 2.0 if deadline is None else (deadline - time.monotonic())
        if title_rem > 0.05:
            try:
                title = str(await asyncio.wait_for(page.title(), timeout=min(2.0, title_rem)) or "")
            except Exception:
                title = ""

    return {
        "html": html_text,
        "inner_text": "",
        "inner_text_len": 0,
        "has_inner_text": False,
        "title": _WHITESPACE_RE.sub(" ", title).strip()[:MAX_TITLE_CHARS],
        "url": _read_page_url_safe(page),
        "from_eval": False,
    }


def navigate_and_capture_playwright_sync(
    page: Any,
    req: ScrapeRequest,
    *,
    skip_goto: bool = False,
    initial_response: Any = None,
    tracker: dict[str, Any] | None = None,
    deadline: float | None = None,
    max_challenge_settle_sec: float = CHALLENGE_SETTLE_MAX_SEC,
) -> ScrapeResult:
    """Navigate (unless skip_goto=True), track final main-frame response, wait for
    load + networkidle + bounded challenge settle, and safely capture synchronized
    HTML, rendered innerText, metadata & screenshot."""
    timeout_sec = max(0.05, req.timeout_ms / 1000.0)
    hard_deadline = deadline if deadline is not None else (time.monotonic() + timeout_sec)
    state = tracker if tracker is not None else attach_main_frame_response_tracker(page)

    response = initial_response
    nav_timed_out = False
    partial_html = ""
    if not skip_goto:
        goto_ms = _compute_goto_timeout_ms(hard_deadline, timeout_sec)
        if goto_ms <= 0:
            raise TimeoutError("scrape deadline exceeded before navigation")
        try:
            response = page.goto(req.url, wait_until="load", timeout=goto_ms)
        except Exception as exc:
            if not is_timeout_error(exc):
                raise
            nav_timed_out = True
            cur_url = _read_page_url_safe(page)
            try:
                partial_html = safe_page_content_sync(page, retries=2, deadline=hard_deadline)
            except Exception:
                partial_html = ""
            if int(state.get("status") or 0) <= 0 and (
                not partial_html or len(partial_html) < 200 or cur_url in ("", "about:blank")
            ):
                raise

    # Best-effort networkidle settle within remaining budget (skip when load already timed out).
    rem_ms = int((hard_deadline - time.monotonic()) * 1000)
    if not nav_timed_out and rem_ms > 1500:
        idle_ms = min(3000, max(500, rem_ms // 4))
        try:
            page.wait_for_load_state("networkidle", timeout=idle_ms)
        except Exception:
            pass

    def _capture_frame_snapshot(
        *,
        retries: int = 3,
        fallback_html: str = "",
        allow_content_fallback: bool = True,
    ) -> dict[str, Any]:
        seq_before = int(state.get("nav_seq") or 0)
        status_before, headers_before = _resolve_response_meta(state, response)
        url_before = str(state.get("url") or "")
        snap = read_rendered_snapshot_sync(
            page,
            deadline=hard_deadline,
            retries=retries,
            fallback_html=fallback_html,
            allow_content_fallback=allow_content_fallback,
        )
        seq_after = int(state.get("nav_seq") or 0)
        http_status, raw_headers, tracker_url = status_before, headers_before, url_before
        nav_drifted = False
        if seq_after != seq_before:
            if (hard_deadline - time.monotonic()) > 0.15:
                retry_seq = int(state.get("nav_seq") or 0)
                retry_status, retry_headers = _resolve_response_meta(state, response)
                retry_url = str(state.get("url") or "")
                try:
                    snap = read_rendered_snapshot_sync(
                        page,
                        deadline=hard_deadline,
                        retries=1,
                        allow_content_fallback=True,
                    )
                    seq_after = int(state.get("nav_seq") or 0)
                    if seq_after == retry_seq:
                        http_status, raw_headers, tracker_url = retry_status, retry_headers, retry_url
                    else:
                        http_status, raw_headers = _resolve_response_meta(state, response)
                        tracker_url = str(state.get("url") or "")
                        nav_drifted = True
                except Exception:
                    seq_after = seq_before
                    nav_drifted = True
            else:
                seq_after = seq_before
                nav_drifted = True
        snap["http_status"] = http_status
        snap["raw_headers"] = raw_headers
        snap["tracker_url"] = tracker_url
        snap["nav_seq"] = seq_after
        snap["nav_drifted"] = nav_drifted
        return snap

    snapshot = _capture_frame_snapshot(
        retries=3,
        fallback_html=partial_html,
        allow_content_fallback=not (nav_timed_out and bool(partial_html)),
    )

    # Bounded challenge-settle loop (up to max_challenge_settle_sec within hard_deadline).
    reserve_sec = min(2.0, timeout_sec * 0.15)
    settle_deadline = min(hard_deadline - reserve_sec, time.monotonic() + max_challenge_settle_sec)
    while time.monotonic() < settle_deadline and looks_like_challenge(
        snapshot["http_status"],
        snapshot["raw_headers"],
        snapshot["title"],
        snapshot["html"],
        snapshot["inner_text"] if snapshot["has_inner_text"] else None,
    ):
        prev_seq = int(state.get("nav_seq") or 0)
        step_ms = min(1000, int((settle_deadline - time.monotonic()) * 1000))
        if step_ms <= 0:
            break
        try:
            page.wait_for_timeout(step_ms)
        except Exception:
            time.sleep(step_ms / 1000.0)
        if int(state.get("nav_seq") or 0) > prev_seq:
            load_rem = int((settle_deadline - time.monotonic()) * 1000)
            if load_rem > 300:
                try:
                    page.wait_for_load_state("load", timeout=min(3000, load_rem))
                except Exception:
                    pass
                idle_rem = int((settle_deadline - time.monotonic()) * 1000)
                if idle_rem > 300:
                    try:
                        page.wait_for_load_state("networkidle", timeout=min(1500, idle_rem))
                    except Exception:
                        pass
        try:
            snapshot = _capture_frame_snapshot(retries=3)
        except Exception:
            continue

    pre_shot_nav_seq = int(snapshot.get("nav_seq") or 0)
    pre_shot_url = str(snapshot.get("url") or "")
    screenshot_bytes: bytes | None = None
    screenshot_attempted = False
    screenshot_retried = False
    if req.capture_screenshot and hasattr(page, "screenshot"):
        for _ in range(2):
            rem_shot = int((hard_deadline - time.monotonic()) * 1000)
            if rem_shot <= 250:
                break
            screenshot_attempted = True
            shot_ms = min(5000, rem_shot)
            shot_call_seq_before = int(state.get("nav_seq") or 0)
            shot_call_url_before = _read_page_url_safe(page)
            try:
                screenshot_bytes = page.screenshot(
                    type="png",
                    full_page=False,
                    timeout=shot_ms,
                )
                shot_call_seq_after = int(state.get("nav_seq") or 0)
                shot_call_url_after = _read_page_url_safe(page)
                shot_call_url_changed = bool(
                    shot_call_url_before
                    and shot_call_url_before != "about:blank"
                    and shot_call_url_after
                    and shot_call_url_after != "about:blank"
                    and shot_call_url_after != shot_call_url_before
                )
                if shot_call_seq_after != shot_call_seq_before or shot_call_url_changed:
                    screenshot_bytes = None
                break
            except Exception as exc:
                if is_navigation_in_flight_error(exc) and time.monotonic() < hard_deadline:
                    load_budget = int((hard_deadline - time.monotonic()) * 1000)
                    if load_budget > 250:
                        screenshot_retried = True
                        try:
                            page.wait_for_load_state("load", timeout=min(1500, load_budget))
                        except Exception:
                            pass
                        continue
                screenshot_bytes = None
                break

    # Synchronize final DOM, rendered innerText, title, URL, status, and headers right
    # after screenshot capture (or if navigation/URL shifted) so verdict and screenshot
    # describe the exact same rendered frame. If navigation occurred before/during
    # screenshot capture and post-screenshot refresh fails, is skipped due to budget,
    # or crosses yet another navigation or route change, drop the screenshot so stale
    # page metadata is never paired with a different page's screenshot.
    seq_after_shot = int(state.get("nav_seq") or 0)
    url_after_shot = _read_page_url_safe(page)
    url_shifted = bool(url_after_shot and url_after_shot != "about:blank" and url_after_shot != pre_shot_url)
    nav_shifted = seq_after_shot != pre_shot_nav_seq
    shot_drifted = nav_shifted or url_shifted or screenshot_retried
    post_sync_ok = False
    url_changed_during_refresh = False

    if (screenshot_attempted or nav_shifted or url_shifted) and (hard_deadline - time.monotonic()) > 0.05:
        refresh_seq_before = int(state.get("nav_seq") or 0)
        try:
            post_snapshot = _capture_frame_snapshot(retries=2, allow_content_fallback=True)
            refresh_seq_after = int(state.get("nav_seq") or 0)
            has_content = bool(post_snapshot["html"] or post_snapshot["from_eval"])
            crossed_nav_during_refresh = (
                refresh_seq_after != refresh_seq_before
                or int(post_snapshot.get("nav_seq") or 0) != refresh_seq_after
                or bool(post_snapshot.get("nav_drifted"))
            )
            if has_content and not crossed_nav_during_refresh:
                snapshot = post_snapshot
                post_url = str(post_snapshot.get("url") or "")
                url_changed_during_refresh = bool(
                    url_after_shot
                    and url_after_shot != "about:blank"
                    and post_url
                    and post_url != "about:blank"
                    and post_url != url_after_shot
                )
                post_sync_ok = refresh_seq_after == seq_after_shot and not url_changed_during_refresh
            elif has_content and not bool(post_snapshot.get("nav_drifted")):
                snapshot = post_snapshot
                post_sync_ok = False
        except Exception:
            post_sync_ok = False

    if screenshot_bytes is not None:
        if url_changed_during_refresh or (shot_drifted and not post_sync_ok):
            screenshot_bytes = None
        elif int(snapshot.get("nav_seq") or 0) != seq_after_shot:
            screenshot_bytes = None

    headers_subset = filter_headers_subset(snapshot["raw_headers"], req.proxy_url)
    final_url = snapshot["url"]
    if not final_url or final_url == "about:blank":
        final_url = str(snapshot["tracker_url"] or req.url)

    html_text = snapshot["html"]
    if snapshot["has_inner_text"]:
        visible_text_sample = snapshot["inner_text"]
        visible_text_chars = int(snapshot.get("inner_text_len") or len(visible_text_sample))
    else:
        _, visible_text_sample, visible_text_chars = extract_html_metadata_with_count(html_text)

    return ScrapeResult(
        http_status=int(snapshot["http_status"]),
        final_url=final_url,
        title=str(snapshot["title"] or ""),
        content_type=headers_subset.get("content-type", ""),
        body_bytes=len(html_text.encode("utf-8", errors="replace")),
        visible_text_sample=visible_text_sample,
        visible_text_chars=visible_text_chars,
        visible_text_is_rendered=bool(snapshot["has_inner_text"]),
        headers_subset=headers_subset,
        html=html_text,
        screenshot_bytes=screenshot_bytes,
    )


async def navigate_and_capture_playwright_async(
    page: Any,
    req: ScrapeRequest,
    *,
    skip_goto: bool = False,
    initial_response: Any = None,
    tracker: dict[str, Any] | None = None,
    deadline: float | None = None,
    max_challenge_settle_sec: float = CHALLENGE_SETTLE_MAX_SEC,
) -> ScrapeResult:
    """Async counterpart to navigate_and_capture_playwright_sync."""
    import asyncio

    timeout_sec = max(0.05, req.timeout_ms / 1000.0)
    hard_deadline = deadline if deadline is not None else (time.monotonic() + timeout_sec)
    state = tracker if tracker is not None else attach_main_frame_response_tracker(page)

    response = initial_response
    nav_timed_out = False
    partial_html = ""
    if not skip_goto:
        goto_ms = _compute_goto_timeout_ms(hard_deadline, timeout_sec)
        if goto_ms <= 0:
            raise TimeoutError("scrape deadline exceeded before navigation")
        try:
            response = await page.goto(req.url, wait_until="load", timeout=goto_ms)
        except Exception as exc:
            if not is_timeout_error(exc):
                raise
            nav_timed_out = True
            cur_url = _read_page_url_safe(page)
            try:
                partial_html = await safe_page_content_async(page, retries=2, deadline=hard_deadline)
            except Exception:
                partial_html = ""
            if int(state.get("status") or 0) <= 0 and (
                not partial_html or len(partial_html) < 200 or cur_url in ("", "about:blank")
            ):
                raise

    rem_ms = int((hard_deadline - time.monotonic()) * 1000)
    if not nav_timed_out and rem_ms > 1500:
        idle_ms = min(3000, max(500, rem_ms // 4))
        try:
            await page.wait_for_load_state("networkidle", timeout=idle_ms)
        except Exception:
            pass

    async def _capture_frame_snapshot(
        *,
        retries: int = 3,
        fallback_html: str = "",
        allow_content_fallback: bool = True,
    ) -> dict[str, Any]:
        seq_before = int(state.get("nav_seq") or 0)
        status_before, headers_before = _resolve_response_meta(state, response)
        url_before = str(state.get("url") or "")
        snap = await read_rendered_snapshot_async(
            page,
            deadline=hard_deadline,
            retries=retries,
            fallback_html=fallback_html,
            allow_content_fallback=allow_content_fallback,
        )
        seq_after = int(state.get("nav_seq") or 0)
        http_status, raw_headers, tracker_url = status_before, headers_before, url_before
        nav_drifted = False
        if seq_after != seq_before:
            if (hard_deadline - time.monotonic()) > 0.15:
                retry_seq = int(state.get("nav_seq") or 0)
                retry_status, retry_headers = _resolve_response_meta(state, response)
                retry_url = str(state.get("url") or "")
                try:
                    snap = await read_rendered_snapshot_async(
                        page,
                        deadline=hard_deadline,
                        retries=1,
                        allow_content_fallback=True,
                    )
                    seq_after = int(state.get("nav_seq") or 0)
                    if seq_after == retry_seq:
                        http_status, raw_headers, tracker_url = retry_status, retry_headers, retry_url
                    else:
                        http_status, raw_headers = _resolve_response_meta(state, response)
                        tracker_url = str(state.get("url") or "")
                        nav_drifted = True
                except Exception:
                    seq_after = seq_before
                    nav_drifted = True
            else:
                seq_after = seq_before
                nav_drifted = True
        snap["http_status"] = http_status
        snap["raw_headers"] = raw_headers
        snap["tracker_url"] = tracker_url
        snap["nav_seq"] = seq_after
        snap["nav_drifted"] = nav_drifted
        return snap

    snapshot = await _capture_frame_snapshot(
        retries=3,
        fallback_html=partial_html,
        allow_content_fallback=not (nav_timed_out and bool(partial_html)),
    )

    reserve_sec = min(2.0, timeout_sec * 0.15)
    settle_deadline = min(hard_deadline - reserve_sec, time.monotonic() + max_challenge_settle_sec)
    while time.monotonic() < settle_deadline and looks_like_challenge(
        snapshot["http_status"],
        snapshot["raw_headers"],
        snapshot["title"],
        snapshot["html"],
        snapshot["inner_text"] if snapshot["has_inner_text"] else None,
    ):
        prev_seq = int(state.get("nav_seq") or 0)
        step_ms = min(1000, int((settle_deadline - time.monotonic()) * 1000))
        if step_ms <= 0:
            break
        try:
            await page.wait_for_timeout(step_ms)
        except Exception:
            await asyncio.sleep(step_ms / 1000.0)
        if int(state.get("nav_seq") or 0) > prev_seq:
            load_rem = int((settle_deadline - time.monotonic()) * 1000)
            if load_rem > 300:
                try:
                    await page.wait_for_load_state("load", timeout=min(3000, load_rem))
                except Exception:
                    pass
                idle_rem = int((settle_deadline - time.monotonic()) * 1000)
                if idle_rem > 300:
                    try:
                        await page.wait_for_load_state("networkidle", timeout=min(1500, idle_rem))
                    except Exception:
                        pass
        try:
            snapshot = await _capture_frame_snapshot(retries=3)
        except Exception:
            continue

    pre_shot_nav_seq = int(snapshot.get("nav_seq") or 0)
    pre_shot_url = str(snapshot.get("url") or "")
    screenshot_bytes: bytes | None = None
    screenshot_attempted = False
    screenshot_retried = False
    if req.capture_screenshot and hasattr(page, "screenshot"):
        for _ in range(2):
            rem_shot = int((hard_deadline - time.monotonic()) * 1000)
            if rem_shot <= 250:
                break
            screenshot_attempted = True
            shot_ms = min(5000, rem_shot)
            shot_call_seq_before = int(state.get("nav_seq") or 0)
            shot_call_url_before = _read_page_url_safe(page)
            try:
                screenshot_bytes = await page.screenshot(
                    type="png",
                    full_page=False,
                    timeout=shot_ms,
                )
                shot_call_seq_after = int(state.get("nav_seq") or 0)
                shot_call_url_after = _read_page_url_safe(page)
                shot_call_url_changed = bool(
                    shot_call_url_before
                    and shot_call_url_before != "about:blank"
                    and shot_call_url_after
                    and shot_call_url_after != "about:blank"
                    and shot_call_url_after != shot_call_url_before
                )
                if shot_call_seq_after != shot_call_seq_before or shot_call_url_changed:
                    screenshot_bytes = None
                break
            except Exception as exc:
                if is_navigation_in_flight_error(exc) and time.monotonic() < hard_deadline:
                    load_budget = int((hard_deadline - time.monotonic()) * 1000)
                    if load_budget > 250:
                        screenshot_retried = True
                        try:
                            await page.wait_for_load_state("load", timeout=min(1500, load_budget))
                        except Exception:
                            pass
                        continue
                screenshot_bytes = None
                break

    seq_after_shot = int(state.get("nav_seq") or 0)
    url_after_shot = _read_page_url_safe(page)
    url_shifted = bool(url_after_shot and url_after_shot != "about:blank" and url_after_shot != pre_shot_url)
    nav_shifted = seq_after_shot != pre_shot_nav_seq
    shot_drifted = nav_shifted or url_shifted or screenshot_retried
    post_sync_ok = False
    url_changed_during_refresh = False

    if (screenshot_attempted or nav_shifted or url_shifted) and (hard_deadline - time.monotonic()) > 0.05:
        refresh_seq_before = int(state.get("nav_seq") or 0)
        try:
            post_snapshot = await _capture_frame_snapshot(retries=2, allow_content_fallback=True)
            refresh_seq_after = int(state.get("nav_seq") or 0)
            has_content = bool(post_snapshot["html"] or post_snapshot["from_eval"])
            crossed_nav_during_refresh = (
                refresh_seq_after != refresh_seq_before
                or int(post_snapshot.get("nav_seq") or 0) != refresh_seq_after
                or bool(post_snapshot.get("nav_drifted"))
            )
            if has_content and not crossed_nav_during_refresh:
                snapshot = post_snapshot
                post_url = str(post_snapshot.get("url") or "")
                url_changed_during_refresh = bool(
                    url_after_shot
                    and url_after_shot != "about:blank"
                    and post_url
                    and post_url != "about:blank"
                    and post_url != url_after_shot
                )
                post_sync_ok = refresh_seq_after == seq_after_shot and not url_changed_during_refresh
            elif has_content and not bool(post_snapshot.get("nav_drifted")):
                snapshot = post_snapshot
                post_sync_ok = False
        except Exception:
            post_sync_ok = False

    if screenshot_bytes is not None:
        if url_changed_during_refresh or (shot_drifted and not post_sync_ok):
            screenshot_bytes = None
        elif int(snapshot.get("nav_seq") or 0) != seq_after_shot:
            screenshot_bytes = None

    headers_subset = filter_headers_subset(snapshot["raw_headers"], req.proxy_url)
    final_url = snapshot["url"]
    if not final_url or final_url == "about:blank":
        final_url = str(snapshot["tracker_url"] or req.url)

    html_text = snapshot["html"]
    if snapshot["has_inner_text"]:
        visible_text_sample = snapshot["inner_text"]
        visible_text_chars = int(snapshot.get("inner_text_len") or len(visible_text_sample))
    else:
        _, visible_text_sample, visible_text_chars = extract_html_metadata_with_count(html_text)

    return ScrapeResult(
        http_status=int(snapshot["http_status"]),
        final_url=final_url,
        title=str(snapshot["title"] or ""),
        content_type=headers_subset.get("content-type", ""),
        body_bytes=len(html_text.encode("utf-8", errors="replace")),
        visible_text_sample=visible_text_sample,
        visible_text_chars=visible_text_chars,
        visible_text_is_rendered=bool(snapshot["has_inner_text"]),
        headers_subset=headers_subset,
        html=html_text,
        screenshot_bytes=screenshot_bytes,
    )
