"""Obscura headless Rust browser adapter (CDP serve mode, supports_screenshots = false)."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import threading
import time
from typing import Any
from urllib.parse import quote, unquote, urlsplit
from urllib.request import urlopen

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    RENDERED_SNAPSHOT_CDP_JS,
    ScrapeRequest,
    ScrapeResult,
    classify_error_kind,
    extract_html_metadata_with_count,
    filter_headers_subset,
    looks_like_challenge,
    parse_rendered_snapshot_payload,
    resolve_command_version,
    scrub_proxy_credentials,
    serve_adapter,
)

OBSCURA_BIN = os.environ.get("OBSCURA_BIN", "/usr/local/bin/obscura")
ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_GEO_LOOKUP_HOST = "ipinfo.io"
_GEO_LOOKUP_PORT = 443
_GEO_LOOKUP_PATH = "/json"
_GEO_LOOKUP_TIMEOUT_SEC = 3.0
_GEO_LOOKUP_MAX_BYTES = 8192
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$"
)


def _parse_allowed_private_proxy_hosts() -> frozenset[str]:
    raw = os.environ.get("OBSCURA_ALLOW_PRIVATE_PROXY_HOSTS", "")
    return frozenset(h.strip().lower() for h in raw.split(",") if h.strip())


def validate_proxy_url(proxy_url: str) -> tuple[str, str]:
    """Strictly validate and canonically rebuild proxy_url before passing to Obscura.

    Obscura v0.2.8 silently falls back to a direct connection if its HTTP client
    rejects a malformed proxy URL, so we fail closed and rebuild a canonical
    scheme://[user[:pass]@]host:port URL with percent-encoded credentials.
    """
    cleaned = (proxy_url or "").strip()
    if not cleaned:
        raise ValueError("empty proxy_url")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("proxy_url contains whitespace or control characters")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ValueError("proxy_url is not a valid URL") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_PROXY_SCHEMES:
        raise ValueError(f"unsupported proxy_url scheme: {parsed.scheme!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("proxy_url must not contain a path, query, or fragment")

    if parsed.netloc.count("@") > 1:
        raise ValueError("proxy_url authority contains multiple '@' separators")

    try:
        raw_host = (parsed.hostname or "").strip().lower()
        port = parsed.port
        username = parsed.username
        password = parsed.password
    except ValueError as exc:
        raise ValueError("proxy_url has invalid authority") from exc

    if not raw_host:
        raise ValueError("proxy_url missing hostname")
    if port is None or port < 1 or port > 65535:
        raise ValueError("proxy_url missing valid port")

    try:
        ip_obj = ipaddress.ip_address(raw_host)
        canonical_host = str(ip_obj)
        host_part = f"[{canonical_host}]" if ip_obj.version == 6 else canonical_host
    except ValueError:
        if len(raw_host) > 253 or not _HOSTNAME_RE.match(raw_host):
            raise ValueError("proxy_url contains invalid hostname") from None
        canonical_host = raw_host
        host_part = canonical_host

    userinfo = ""
    if username is not None:
        enc_user = quote(unquote(username), safe="")
        if password is not None:
            enc_pass = quote(unquote(password), safe="")
            userinfo = f"{enc_user}:{enc_pass}@"
        else:
            userinfo = f"{enc_user}@"

    canonical_url = f"{scheme}://{userinfo}{host_part}:{port}"
    return canonical_url, canonical_host


def _append_proxy_flags(
    cmd: list[str],
    proxy_url: str,
    allowed_private_proxy_hosts: frozenset[str] | None = None,
) -> None:
    if not proxy_url:
        return
    canonical_proxy, proxy_host = validate_proxy_url(proxy_url)
    cmd.extend(["--proxy", canonical_proxy])
    allowed_hosts = (
        _parse_allowed_private_proxy_hosts()
        if allowed_private_proxy_hosts is None
        else allowed_private_proxy_hosts
    )
    # Only permit dialing a private-network proxy when the proxy hostname
    # explicitly matches our configured SSRF-enforcing egress proxy host.
    if proxy_host in allowed_hosts:
        cmd.append("--allow-private-network")


def build_fetch_command(
    req: ScrapeRequest,
    *,
    obscura_bin: str = OBSCURA_BIN,
    allowed_private_proxy_hosts: frozenset[str] | None = None,
) -> list[str]:
    """Build a validated `obscura fetch` CLI command (retained for unit tests/diagnostics)."""
    cmd = [obscura_bin, "fetch", req.url, "--dump", "html", "--stealth"]
    _append_proxy_flags(cmd, req.proxy_url, allowed_private_proxy_hosts)
    return cmd


def build_serve_command(
    req: ScrapeRequest,
    port: int,
    *,
    obscura_bin: str = OBSCURA_BIN,
    allowed_private_proxy_hosts: frozenset[str] | None = None,
) -> list[str]:
    """Build a validated `obscura serve` CDP server command on 127.0.0.1:<port>."""
    cmd = [
        obscura_bin,
        "serve",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--stealth",
        "--quiet",
    ]
    _append_proxy_flags(cmd, req.proxy_url, allowed_private_proxy_hosts)
    return cmd


def _lookup_exit_ip_geo(
    canonical_proxy: str,
    timeout_sec: float = _GEO_LOOKUP_TIMEOUT_SEC,
    *,
    target_host: str = _GEO_LOOKUP_HOST,
    target_port: int = _GEO_LOOKUP_PORT,
    target_path: str = _GEO_LOOKUP_PATH,
    use_tls: bool = True,
) -> tuple[str, str] | None:
    """Best-effort exit-IP timezone and geolocation lookup strictly through canonical_proxy.

    Uses an explicit HTTP CONNECT tunnel (or explicit proxy HTTPConnection when use_tls=False
    in unit tests) rather than urllib ProxyHandler so NO_PROXY environment variables can never
    bypass the proxy into a direct connection. Runs inside a daemon thread supervised by a
    hard wall-clock timeout that forcefully closes the underlying socket on expiry so slow
    CONNECT headers, TLS handshakes, response headers, or body drips can never exceed
    timeout_sec.
    """
    if not canonical_proxy or timeout_sec <= 0.05:
        return None
    parsed = urlsplit(canonical_proxy)
    scheme = parsed.scheme.lower()
    if scheme != "http" or not parsed.hostname or parsed.port is None:
        return None

    geo_deadline = time.monotonic() + timeout_sec
    proxy_host = parsed.hostname
    proxy_port = parsed.port
    proxy_headers: dict[str, str] = {}
    if parsed.username is not None:
        user = unquote(parsed.username)
        pwd = unquote(parsed.password or "")
        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        proxy_headers["Proxy-Authorization"] = f"Basic {token}"

    done = threading.Event()
    result_holder: dict[str, Any] = {"geo": None, "conn": None, "sock": None, "resp": None}

    def _close_active_conn() -> None:
        sockets: list[Any] = []
        retained_sock = result_holder.get("sock")
        if retained_sock is not None:
            sockets.append(retained_sock)
        conn = result_holder.get("conn")
        if conn is not None:
            conn_sock = getattr(conn, "sock", None)
            if conn_sock is not None and conn_sock not in sockets:
                sockets.append(conn_sock)
        resp = result_holder.get("resp")
        if resp is not None:
            fp = getattr(resp, "fp", None)
            raw_fp = getattr(fp, "raw", None)
            resp_sock = getattr(raw_fp, "_sock", None)
            if resp_sock is not None and resp_sock not in sockets:
                sockets.append(resp_sock)
        for sock in sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _worker() -> None:
        try:
            rem = geo_deadline - time.monotonic()
            if rem <= 0.02:
                return
            if use_tls:
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                    proxy_host,
                    proxy_port,
                    timeout=rem,
                    context=ssl.create_default_context(),
                )
                conn.set_tunnel(target_host, target_port, headers=proxy_headers or None)
                req_target = target_path
                req_headers = {"Host": target_host, "Connection": "close"}
            else:
                conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=rem)
                req_target = f"http://{target_host}:{target_port}{target_path}"
                req_headers = {"Host": target_host, "Connection": "close", **proxy_headers}
            result_holder["conn"] = conn

            conn.connect()
            active_sock = conn.sock
            if active_sock is not None:
                result_holder["sock"] = active_sock
            rem = geo_deadline - time.monotonic()
            if rem <= 0.02:
                return
            if active_sock is not None:
                active_sock.settimeout(rem)
            conn.request("GET", req_target, headers=req_headers)
            rem = geo_deadline - time.monotonic()
            if rem <= 0.02:
                return
            if active_sock is not None:
                active_sock.settimeout(rem)
            resp = conn.getresponse()
            result_holder["resp"] = resp
            if resp.status != 200:
                return

            chunks: list[bytes] = []
            total = 0
            while total < _GEO_LOOKUP_MAX_BYTES:
                rem = geo_deadline - time.monotonic()
                if rem <= 0.0:
                    return
                if active_sock is not None:
                    active_sock.settimeout(rem)
                chunk = resp.read1(min(1024, _GEO_LOOKUP_MAX_BYTES - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)

            if time.monotonic() > geo_deadline:
                return
            data = json.loads(b"".join(chunks).decode("utf-8", errors="replace"))
            tz = str(data.get("timezone") or "").strip()
            loc = str(data.get("loc") or "").strip()
            if tz and "," in loc:
                lat_s, lon_s = (p.strip() for p in loc.split(",", 1))
                float(lat_s)
                float(lon_s)
                result_holder["geo"] = (tz, f"{lat_s},{lon_s}")
        except Exception:
            return
        finally:
            _close_active_conn()
            done.set()

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    wait_rem = max(0.0, geo_deadline - time.monotonic())
    if not done.wait(timeout=wait_rem):
        _close_active_conn()
        thread.join(timeout=0.05)
        return None
    return result_holder.get("geo")


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_cdp_ready(port: int, deadline: float, proc: subprocess.Popen[bytes]) -> None:
    url = f"http://127.0.0.1:{port}/json/version"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = (proc.stderr.read() if proc.stderr else b"").decode("utf-8", errors="replace").strip()
            raise RuntimeError(err or f"obscura serve exited early with code {proc.returncode}")
        try:
            with urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise TimeoutError("timed out waiting for obscura CDP server")


class _MinimalWS:
    """Minimal RFC 6455 loopback WebSocket client using Python stdlib only."""

    def __init__(self, host: str, port: int, path: str, timeout: float = 5.0) -> None:
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._buf = bytearray()
        self._fragments: list[bytes] = []
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self._sock.sendall(handshake)
        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("obscura WebSocket closed during handshake")
            self._buf.extend(chunk)
        sep = self._buf.index(b"\r\n\r\n")
        header_block = bytes(self._buf[:sep]).decode("latin-1", errors="replace")
        del self._buf[: sep + 4]
        first_line = header_block.splitlines()[0] if header_block else ""
        if "101" not in first_line:
            raise ConnectionError(f"obscura WebSocket handshake failed: {first_line}")

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _fill_until(self, needed: int, deadline: float) -> None:
        """Buffer incoming bytes until len(self._buf) >= needed without consuming partial data."""
        while len(self._buf) < needed:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("obscura WebSocket read timed out")
            self._sock.settimeout(min(1.0, max(0.05, rem)))
            try:
                chunk = self._sock.recv(max(4096, needed - len(self._buf)))
            except socket.timeout:
                continue
            if not chunk:
                raise ConnectionError("obscura WebSocket closed")
            self._buf.extend(chunk)

    def send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x80 | (opcode & 0x0F)])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self._sock.sendall(bytes(header) + mask + masked)

    def send_json(self, obj: dict[str, Any]) -> None:
        self.send_frame(0x1, json.dumps(obj, separators=(",", ":")).encode("utf-8"))

    def recv_json(self, deadline: float) -> dict[str, Any]:
        """Receive one complete JSON WebSocket message without losing framing on timeout."""
        while True:
            self._fill_until(2, deadline)
            fin = bool(self._buf[0] & 0x80)
            opcode = self._buf[0] & 0x0F
            masked = bool(self._buf[1] & 0x80)
            length = self._buf[1] & 0x7F
            offset = 2
            if length == 126:
                self._fill_until(offset + 2, deadline)
                length = struct.unpack("!H", bytes(self._buf[offset : offset + 2]))[0]
                offset += 2
            elif length == 127:
                self._fill_until(offset + 8, deadline)
                length = struct.unpack("!Q", bytes(self._buf[offset : offset + 8]))[0]
                offset += 8
            mask_len = 4 if masked else 0
            total_frame = offset + mask_len + length
            self._fill_until(total_frame, deadline)

            # Complete frame is buffered; now consume atomically from self._buf.
            mask_key = bytes(self._buf[offset : offset + mask_len]) if masked else b""
            payload = bytes(self._buf[offset + mask_len : total_frame])
            del self._buf[:total_frame]
            if masked:
                payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))

            if opcode == 0x9:  # Ping -> Pong
                self.send_frame(0xA, payload)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode == 0x8:  # Close
                raise ConnectionError("obscura WebSocket closed by server")
            if opcode in (0x1, 0x2, 0x0):
                self._fragments.append(payload)
                if fin:
                    full = b"".join(self._fragments)
                    self._fragments.clear()
                    return json.loads(full.decode("utf-8", errors="replace"))


class _ObscuraCDPSession:
    def __init__(self, ws: _MinimalWS) -> None:
        self._ws = ws
        self._next_id = 1
        self.session_id: str = ""
        self.main_frame_id: str = ""
        self.main_loader_id: str = ""
        self.main_status: int = 0
        self.main_headers: dict[str, Any] = {}
        self.final_url: str = ""
        self.nav_seq: int = 0
        self._main_response_loader_id: str = ""
        self._doc_responses_by_loader: dict[str, tuple[int, dict[str, Any]]] = {}
        self._doc_responses_by_url: dict[str, tuple[int, dict[str, Any]]] = {}
        self.load_fired: bool = False
        self.network_idle_fired: bool = False
        self.loading_failed_error: str = ""

    def _handle_event(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        if not method:
            return
        if self.session_id and msg.get("sessionId") not in (None, self.session_id):
            return
        params = msg.get("params") or {}
        if method == "Network.responseReceived":
            res_type = str(params.get("type") or "").lower()
            if res_type == "document":
                frame_id = str(params.get("frameId") or "")
                loader_id = str(params.get("loaderId") or "")
                request_id = str(params.get("requestId") or "")
                # Obscura v0.2.8 may emit iframe Document responses with the same frameId
                # as the main page, but with a distinct requestId/loaderId. When main_loader_id
                # is known, require matching loaderId/requestId in addition to frameId.
                if self.main_frame_id and frame_id and frame_id != self.main_frame_id:
                    return
                if loader_id.startswith("loader-blank-"):
                    return
                resp = params.get("response") or {}
                status = int(resp.get("status") or 0)
                raw_h = resp.get("headers")
                hdrs = dict(raw_h) if isinstance(raw_h, dict) else {}
                resp_loader_id = loader_id.strip()
                if self.main_loader_id:
                    if loader_id and loader_id != self.main_loader_id:
                        # Cache pending Document responses by loaderId without mutating the
                        # currently committed document so iframes remain ignored while a
                        # subsequent top-level Page.frameNavigated applies its true status/headers.
                        if status > 0 and resp_loader_id:
                            self._doc_responses_by_loader[resp_loader_id] = (status, dict(hdrs))
                        return
                    if request_id and request_id != self.main_loader_id and loader_id != self.main_loader_id:
                        if status > 0 and resp_loader_id:
                            self._doc_responses_by_loader[resp_loader_id] = (status, dict(hdrs))
                        return
                if status > 0:
                    self.main_status = status
                    self.main_headers = hdrs
                    self._main_response_loader_id = resp_loader_id
                    resp_url = str(resp.get("url") or "").strip()
                    if resp_url:
                        self.final_url = resp_url
                        self._doc_responses_by_url[resp_url] = (status, dict(self.main_headers))
                    if resp_loader_id:
                        self._doc_responses_by_loader[resp_loader_id] = (status, dict(self.main_headers))
                    self.nav_seq += 1
        elif method == "Network.loadingFailed":
            res_type = str(params.get("type") or "").lower()
            loader_id = str(params.get("loaderId") or "")
            if res_type == "document" and self.main_status <= 0:
                if not self.main_loader_id or not loader_id or loader_id == self.main_loader_id:
                    err_txt = str(params.get("errorText") or "")
                    if err_txt:
                        self.loading_failed_error = err_txt
        elif method == "Page.frameNavigated":
            frame = params.get("frame") or {}
            if not frame.get("parentId"):
                if frame.get("id"):
                    self.main_frame_id = str(frame["id"])
                lid = str(frame.get("loaderId") or "").strip()
                if lid and not lid.startswith("loader-blank-"):
                    self.main_loader_id = lid
                nav_url = str(frame.get("url") or "").strip()
                nav_type = str(params.get("type") or "")
                was_chrome_error = self.final_url.lower().startswith("chrome-error://")
                if nav_url.lower().startswith("chrome-error://"):
                    self.final_url = nav_url
                    self.main_status = 0
                    self.main_headers = {}
                    self._main_response_loader_id = lid
                    self.nav_seq += 1
                elif nav_url and (nav_url != "about:blank" or was_chrome_error):
                    changed = nav_url != self.final_url
                    self.final_url = nav_url
                    is_bfcache = nav_type == "BackForwardCacheRestore"
                    loader_changed = bool(
                        lid
                        and lid != self._main_response_loader_id
                    )
                    if is_bfcache or was_chrome_error or loader_changed:
                        cached = self._doc_responses_by_loader.get(lid) if lid else None
                        if cached is None and not lid:
                            cached = self._doc_responses_by_url.get(nav_url)
                        if cached is not None:
                            self.main_status, cached_headers = cached
                            self.main_headers = dict(cached_headers)
                            self._main_response_loader_id = lid
                        elif is_bfcache or loader_changed:
                            self.main_status = 0
                            self.main_headers = {}
                            self._main_response_loader_id = lid
                    if changed or was_chrome_error or is_bfcache or loader_changed:
                        self.nav_seq += 1
        elif method == "Page.navigatedWithinDocument":
            frame_id = str(params.get("frameId") or "")
            if not self.main_frame_id or not frame_id or frame_id == self.main_frame_id:
                nav_url = str(params.get("url") or "").strip()
                if nav_url and nav_url != "about:blank" and not nav_url.lower().startswith("chrome-error://"):
                    if nav_url != self.final_url:
                        self.final_url = nav_url
                        if self.main_status > 0:
                            self._doc_responses_by_url[nav_url] = (self.main_status, dict(self.main_headers))
                        self.nav_seq += 1
        elif method == "Page.loadEventFired":
            self.load_fired = True
        elif method == "Page.lifecycleEvent":
            name = str(params.get("name") or "")
            if name == "load":
                self.load_fired = True
            elif name == "networkIdle":
                self.network_idle_fired = True

    def call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        use_session: bool = True,
        deadline: float,
    ) -> dict[str, Any]:
        msg_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": msg_id, "method": method}
        if use_session and self.session_id:
            payload["sessionId"] = self.session_id
        if params is not None:
            payload["params"] = params
        self._ws.send_json(payload)
        while time.monotonic() < deadline:
            msg = self._ws.recv_json(deadline)
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"obscura CDP {method} error: {msg['error']}")
                return msg.get("result") or {}
            self._handle_event(msg)
        raise TimeoutError(f"obscura CDP {method} timed out")

    def drain_until(self, deadline: float, stop_predicate: Any = None) -> None:
        while time.monotonic() < deadline:
            if stop_predicate is not None and stop_predicate():
                return
            try:
                msg = self._ws.recv_json(min(deadline, time.monotonic() + 0.25))
            except TimeoutError:
                continue
            self._handle_event(msg)


def _read_obscura_snapshot(cdp: Any, deadline: float) -> dict[str, Any]:
    """Read an atomic DOM/innerText/title/URL snapshot paired with main-frame status/headers."""
    for attempt in range(2):
        eval_dl = min(deadline, time.monotonic() + 4.0)
        if eval_dl <= time.monotonic():
            raise TimeoutError("obscura snapshot exceeded scrape deadline")
        nav_seq_before = int(getattr(cdp, "nav_seq", 0) or 0)
        status_before = int(getattr(cdp, "main_status", 0) or 0)
        headers_before = dict(getattr(cdp, "main_headers", None) or {})
        cdp_url_before = str(getattr(cdp, "final_url", "") or "")

        parsed: dict[str, Any] | None = None
        try:
            snap_r = cdp.call(
                "Runtime.evaluate",
                {"expression": RENDERED_SNAPSHOT_CDP_JS, "returnByValue": True},
                deadline=eval_dl,
            )
            parsed = parse_rendered_snapshot_payload((snap_r.get("result") or {}).get("value"))
        except TimeoutError:
            raise
        except Exception:
            parsed = None

        if parsed is None:
            html_r = cdp.call(
                "Runtime.evaluate",
                {"expression": "document.documentElement ? document.documentElement.outerHTML : ''", "returnByValue": True},
                deadline=min(deadline, time.monotonic() + 4.0),
            )
            title_r = cdp.call(
                "Runtime.evaluate",
                {"expression": "document.title || ''", "returnByValue": True},
                deadline=min(deadline, time.monotonic() + 4.0),
            )
            url_r = cdp.call(
                "Runtime.evaluate",
                {"expression": "window.location.href || ''", "returnByValue": True},
                deadline=min(deadline, time.monotonic() + 4.0),
            )
            fallback_url = str((url_r.get("result") or {}).get("value") or "").strip()
            if fallback_url.lower().startswith("chrome-error://"):
                fallback_url = ""
            parsed = {
                "html": str((html_r.get("result") or {}).get("value") or ""),
                "inner_text": "",
                "inner_text_len": 0,
                "has_inner_text": False,
                "title": str((title_r.get("result") or {}).get("value") or ""),
                "url": fallback_url,
            }

        nav_seq_after = int(getattr(cdp, "nav_seq", 0) or 0)
        if nav_seq_after != nav_seq_before and attempt == 0 and (deadline - time.monotonic()) > 0.25:
            continue
        return {
            **parsed,
            "status": status_before,
            "headers": headers_before,
            "cdp_url": cdp_url_before,
            "nav_seq": nav_seq_before,
        }
    raise TimeoutError("obscura snapshot exceeded scrape deadline")


def _build_obscura_scrape_result(snap: dict[str, Any], req: ScrapeRequest) -> ScrapeResult:
    """Build ScrapeResult from an Obscura snapshot while preserving authoritative
    empty rendered innerText whenever JS evaluation succeeded."""
    html_text = str(snap.get("html") or "")
    headers_subset = filter_headers_subset(snap.get("headers"), req.proxy_url)
    content_type = headers_subset.get("content-type", "")
    if not content_type and html_text:
        content_type = "text/html; charset=utf-8"

    cdp_url = str(snap.get("cdp_url") or "").strip()
    cur_url = str(snap.get("url") or "").strip()
    if cdp_url.lower().startswith("chrome-error://"):
        final_url = cdp_url
    elif cur_url and cur_url != "about:blank" and not cur_url.lower().startswith("chrome-error://"):
        final_url = cur_url
    else:
        final_url = cdp_url or req.url

    rendered_text_available = bool(snap.get("has_inner_text"))
    if rendered_text_available:
        visible_text_sample = str(snap.get("inner_text") or "")
        visible_text_chars = int(snap.get("inner_text_len") or len(visible_text_sample))
        visible_text_is_rendered = True
    else:
        _, visible_text_sample, visible_text_chars = extract_html_metadata_with_count(html_text)
        visible_text_is_rendered = False

    return ScrapeResult(
        http_status=int(snap.get("status") or 0),
        final_url=final_url,
        title=str(snap.get("title") or ""),
        content_type=content_type,
        body_bytes=len(html_text.encode("utf-8", errors="replace")),
        visible_text_sample=visible_text_sample,
        visible_text_chars=visible_text_chars,
        visible_text_is_rendered=visible_text_is_rendered,
        headers_subset=headers_subset,
        html=html_text,
    )


def _terminate_proc_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate the entire process group unconditionally so surviving children
    never outlive a group leader that already exited."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
    if proc.poll() is None:
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass
    else:
        time.sleep(0.1)
    # Always send SIGKILL to the process group to reap any surviving descendants.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    if proc.poll() is None:
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


def scrape(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec
    port = _pick_free_port()

    canonical_proxy = ""
    if req.proxy_url:
        try:
            canonical_proxy, _ = validate_proxy_url(req.proxy_url)
        except ValueError as exc:
            return ScrapeResult(
                http_status=0,
                final_url=req.url,
                error_kind="proxy_error",
                error_message=scrub_proxy_credentials(str(exc), req.proxy_url),
            )

    try:
        cmd = build_serve_command(req, port)
    except ValueError as exc:
        return ScrapeResult(
            http_status=0,
            final_url=req.url,
            error_kind="proxy_error",
            error_message=scrub_proxy_credentials(str(exc), req.proxy_url),
        )

    proc_env = dict(os.environ)
    proc_env["OBSCURA_NAV_TIMEOUT_MS"] = str(int(timeout_sec * 1000))
    if canonical_proxy and (deadline - time.monotonic()) > 10.0:
        geo = _lookup_exit_ip_geo(canonical_proxy, timeout_sec=min(_GEO_LOOKUP_TIMEOUT_SEC, deadline - time.monotonic() - 8.0))
        if geo is not None:
            proc_env["OBSCURA_TIMEZONE"], proc_env["OBSCURA_GEOLOCATION"] = geo

    proc = subprocess.Popen(
        cmd,
        env=proc_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    ws: _MinimalWS | None = None
    try:
        _wait_for_cdp_ready(port, min(deadline, time.monotonic() + 8.0), proc)
        ws = _MinimalWS("127.0.0.1", port, "/devtools/browser", timeout=min(5.0, max(1.0, deadline - time.monotonic())))
        cdp = _ObscuraCDPSession(ws)

        created = cdp.call("Target.createTarget", {"url": "about:blank"}, use_session=False, deadline=deadline)
        target_id = str(created.get("targetId") or "")
        if not target_id:
            raise RuntimeError("obscura Target.createTarget returned empty targetId")
        cdp.main_frame_id = target_id

        attached = cdp.call(
            "Target.attachToTarget",
            {"targetId": target_id, "flatten": True},
            use_session=False,
            deadline=deadline,
        )
        cdp.session_id = str(attached.get("sessionId") or "")
        if not cdp.session_id:
            raise RuntimeError("obscura Target.attachToTarget returned empty sessionId")

        cdp.call("Network.enable", deadline=deadline)
        cdp.call("Page.enable", deadline=deadline)

        # Reset flags after initial about:blank lifecycle events before real navigation.
        cdp.load_fired = False
        cdp.network_idle_fired = False
        cdp.main_status = 0
        cdp.main_headers = {}
        cdp.nav_seq = 0

        nav_deadline = max(time.monotonic() + 2.0, deadline - min(2.0, timeout_sec * 0.15))
        nav_res = cdp.call("Page.navigate", {"url": req.url}, deadline=nav_deadline)
        if nav_res.get("frameId"):
            cdp.main_frame_id = str(nav_res["frameId"])
        if nav_res.get("loaderId"):
            cdp.main_loader_id = str(nav_res["loaderId"])
        if nav_res.get("errorText"):
            err_txt = str(nav_res["errorText"])
            err_kind = classify_error_kind(RuntimeError(err_txt))
            if err_kind != "proxy_error":
                err_kind = "network_error"
            return ScrapeResult(
                http_status=0,
                final_url=req.url,
                error_kind=err_kind,
                error_message=scrub_proxy_credentials(err_txt, req.proxy_url),
            )

        # Wait for loadEventFired (or networkIdle) within navigation budget.
        cdp.drain_until(nav_deadline, stop_predicate=lambda: cdp.load_fired or bool(cdp.loading_failed_error))

        if cdp.loading_failed_error and cdp.main_status <= 0:
            err_txt = cdp.loading_failed_error
            err_kind = classify_error_kind(RuntimeError(err_txt))
            if err_kind != "proxy_error":
                err_kind = "network_error"
            return ScrapeResult(
                http_status=0,
                final_url=req.url,
                error_kind=err_kind,
                error_message=scrub_proxy_credentials(err_txt, req.proxy_url),
            )

        # Brief networkIdle settle.
        idle_end = min(deadline - 1.5, time.monotonic() + 2.5)
        if not cdp.network_idle_fired and idle_end > time.monotonic():
            cdp.drain_until(idle_end, stop_predicate=lambda: cdp.network_idle_fired)

        snap = _read_obscura_snapshot(cdp, deadline)

        # Bounded challenge-settle loop (up to 12s within timeout_ms).
        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            snap["status"],
            snap["headers"],
            snap["title"],
            snap["html"],
            snap["inner_text"] if snap.get("has_inner_text") else None,
        ):
            step_end = min(settle_deadline, time.monotonic() + 1.0)
            cdp.drain_until(step_end)
            try:
                snap = _read_obscura_snapshot(cdp, deadline)
            except Exception:
                continue

        html_text = str(snap["html"] or "")
        if int(snap["status"]) <= 0 and not html_text.strip() and time.monotonic() >= deadline - 0.5:
            return ScrapeResult(
                http_status=0,
                final_url=req.url,
                error_kind="timeout",
                error_message=f"obscura exceeded timeout_ms={req.timeout_ms}",
            )

        return _build_obscura_scrape_result(snap, req)
    except TimeoutError:
        return ScrapeResult(
            http_status=0,
            final_url=req.url,
            error_kind="timeout",
            error_message=f"obscura exceeded timeout_ms={req.timeout_ms}",
        )
    finally:
        if ws is not None:
            ws.close()
        _terminate_proc_group(proc)


if __name__ == "__main__":
    serve_adapter(
        "obscura",
        scrape,
        supports_screenshots=False,
        tool_version=resolve_command_version(
            [OBSCURA_BIN, "--version"],
            fallback=os.environ.get("OBSCURA_VERSION", ""),
        ),
    )
