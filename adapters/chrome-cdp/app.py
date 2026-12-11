"""Unpatched Chromium via raw Chrome DevTools Protocol (CDP) WebSocket (control baseline)."""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from typing import Any
from urllib.parse import urlparse
from urllib.request import urlopen

import websocket

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    RENDERED_SNAPSHOT_CDP_JS,
    ScrapeRequest,
    ScrapeResult,
    classify_error_kind,
    extract_html_metadata_with_count,
    filter_headers_subset,
    is_navigation_in_flight_error,
    looks_like_challenge,
    parse_proxy_url,
    parse_rendered_snapshot_payload,
    resolve_command_version,
    scrub_proxy_credentials,
    serve_adapter,
)

CHROMIUM_BIN = os.environ.get("CHROMIUM_BIN", "/usr/bin/chromium")

_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "socks4": 1080,
    "socks4a": 1080,
    "socks5": 1080,
    "socks5h": 1080,
}


def _parse_host_port(raw_origin: str) -> tuple[str, int | None] | None:
    cleaned = (raw_origin or "").strip()
    if not cleaned:
        return None
    candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urlparse(candidate)
    if not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    port = parsed.port
    if port is None and "://" in cleaned:
        port = _DEFAULT_PORTS.get(parsed.scheme.lower())
    return host, port


def _should_provide_proxy_auth(auth_challenge: dict[str, Any] | None, proxy_server: str) -> bool:
    """Return True strictly when a Proxy auth challenge matches the configured proxy host and exact port."""
    if not auth_challenge or not proxy_server:
        return False
    if str(auth_challenge.get("source") or "") != "Proxy":
        return False
    proxy_hp = _parse_host_port(proxy_server)
    challenge_hp = _parse_host_port(str(auth_challenge.get("origin") or ""))
    if proxy_hp is None or challenge_hp is None:
        return False
    proxy_host, proxy_port = proxy_hp
    chal_host, chal_port = challenge_hp
    if proxy_port is None or chal_port is None:
        return False
    return chal_host == proxy_host and chal_port == proxy_port


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_cdp_target(port: int, deadline: float) -> str:
    list_url = f"http://127.0.0.1:{port}/json/list"
    while time.monotonic() < deadline:
        try:
            with urlopen(list_url, timeout=1.0) as resp:
                targets = json.loads(resp.read().decode("utf-8"))
            for target in targets:
                if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
                    return str(target["webSocketDebuggerUrl"])
        except Exception:
            time.sleep(0.1)
    raise TimeoutError("timed out waiting for Chromium CDP endpoint")


class _CDPSession:
    def __init__(
        self,
        ws: websocket.WebSocket,
        proxy_server: str = "",
        proxy_auth: tuple[str, str] | None = None,
    ) -> None:
        self._ws = ws
        self._next_id = 1
        self._proxy_server = proxy_server
        self._proxy_auth = proxy_auth
        self.main_frame_id: str = ""
        self.main_status: int = 0
        self.main_headers: dict[str, Any] = {}
        self.final_url: str = ""
        self.nav_seq: int = 0
        self._main_response_loader_id: str = ""
        self._doc_responses_by_loader: dict[str, tuple[int, dict[str, Any]]] = {}
        self._doc_responses_by_url: dict[str, tuple[int, dict[str, Any]]] = {}
        self.load_fired: bool = False
        self.dom_ready_fired: bool = False

    def send(self, method: str, params: dict[str, Any] | None = None) -> int:
        msg_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._ws.send(json.dumps(payload))
        return msg_id

    def _handle_event(self, event: dict[str, Any]) -> None:
        method = event.get("method")
        params = event.get("params") or {}
        if method == "Network.responseReceived" and params.get("type") == "Document":
            frame_id = str(params.get("frameId") or "")
            if self.main_frame_id:
                if frame_id and frame_id != self.main_frame_id:
                    return
            elif frame_id:
                self.main_frame_id = frame_id
            resp = params.get("response") or {}
            status = int(resp.get("status") or 0)
            if status > 0:
                self.main_status = status
                raw_h = resp.get("headers") or {}
                self.main_headers = dict(raw_h) if isinstance(raw_h, dict) else {}
                loader_id = str(params.get("loaderId") or "").strip()
                self._main_response_loader_id = loader_id
                resp_url = str(resp.get("url") or "").strip()
                if resp_url:
                    self.final_url = resp_url
                    self._doc_responses_by_url[resp_url] = (status, dict(self.main_headers))
                if loader_id:
                    self._doc_responses_by_loader[loader_id] = (status, dict(self.main_headers))
                self.nav_seq += 1
        elif method == "Page.frameNavigated":
            frame = params.get("frame") or {}
            if not frame.get("parentId"):
                frame_id = str(frame.get("id") or "")
                if frame_id and not self.main_frame_id:
                    self.main_frame_id = frame_id
                if not self.main_frame_id or not frame_id or frame_id == self.main_frame_id:
                    nav_url = str(frame.get("url") or "").strip()
                    nav_loader_id = str(frame.get("loaderId") or "").strip()
                    nav_type = str(params.get("type") or "")
                    was_chrome_error = self.final_url.lower().startswith("chrome-error://")
                    if nav_url.lower().startswith("chrome-error://"):
                        self.final_url = nav_url
                        self.main_status = 0
                        self.main_headers = {}
                        self._main_response_loader_id = nav_loader_id
                        self.nav_seq += 1
                    elif nav_url and (nav_url != "about:blank" or was_chrome_error):
                        changed = nav_url != self.final_url
                        self.final_url = nav_url
                        is_bfcache = nav_type == "BackForwardCacheRestore"
                        loader_changed = bool(
                            nav_loader_id
                            and nav_loader_id != self._main_response_loader_id
                        )
                        if is_bfcache or was_chrome_error or loader_changed:
                            cached = (
                                self._doc_responses_by_loader.get(nav_loader_id)
                                if nav_loader_id
                                else None
                            )
                            if cached is None and not nav_loader_id:
                                cached = self._doc_responses_by_url.get(nav_url)
                            if cached is not None:
                                self.main_status, cached_headers = cached
                                self.main_headers = dict(cached_headers)
                                self._main_response_loader_id = nav_loader_id
                            elif is_bfcache or loader_changed:
                                self.main_status = 0
                                self.main_headers = {}
                                self._main_response_loader_id = nav_loader_id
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
        elif method == "Page.domContentEventFired":
            self.dom_ready_fired = True
        elif method == "Page.loadEventFired":
            self.load_fired = True
        elif method == "Fetch.requestPaused":
            req_id = params.get("requestId")
            if req_id:
                self.send("Fetch.continueRequest", {"requestId": req_id})
        elif method == "Fetch.authRequired":
            req_id = params.get("requestId")
            if not req_id:
                return
            auth_challenge = params.get("authChallenge") or {}
            if self._proxy_auth is not None and _should_provide_proxy_auth(auth_challenge, self._proxy_server):
                self.send(
                    "Fetch.continueWithAuth",
                    {
                        "requestId": req_id,
                        "authChallengeResponse": {
                            "response": "ProvideCredentials",
                            "username": self._proxy_auth[0],
                            "password": self._proxy_auth[1],
                        },
                    },
                )
            elif str(auth_challenge.get("source") or "") == "Proxy":
                self.send(
                    "Fetch.continueWithAuth",
                    {
                        "requestId": req_id,
                        "authChallengeResponse": {"response": "CancelAuth"},
                    },
                )
            else:
                # Never supply proxy credentials to origin HTTP 401 challenges.
                self.send(
                    "Fetch.continueWithAuth",
                    {
                        "requestId": req_id,
                        "authChallengeResponse": {"response": "Default"},
                    },
                )

    def call(self, method: str, params: dict[str, Any] | None = None, timeout_sec: float = 10.0) -> dict[str, Any]:
        if timeout_sec <= 0:
            raise TimeoutError(f"CDP {method} exceeded deadline")
        msg_id = self.send(method, params)
        deadline = time.monotonic() + timeout_sec
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self._ws.settimeout(min(1.0, remaining))
            try:
                raw = self._ws.recv()
            except websocket.WebSocketTimeoutException:
                continue
            msg = json.loads(raw)
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result") or {}
            if "method" in msg:
                self._handle_event(msg)
        raise TimeoutError(f"CDP {method} timed out")

    def drain_events(self, deadline: float, stop_predicate: Any = None) -> None:
        while True:
            if stop_predicate is not None and stop_predicate():
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            self._ws.settimeout(min(0.25, remaining))
            try:
                raw = self._ws.recv()
            except websocket.WebSocketTimeoutException:
                continue
            msg = json.loads(raw)
            if "method" in msg:
                self._handle_event(msg)

    def wait_for_load(self, deadline: float) -> None:
        self.drain_events(deadline, stop_predicate=lambda: self.load_fired)


def _read_cdp_snapshot(cdp: Any, deadline: float) -> dict[str, Any]:
    """Read an atomic single-eval DOM/innerText/title/URL snapshot paired with
    main-frame status/headers at the same nav_seq."""
    for attempt in range(2):
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("chrome-cdp snapshot exceeded scrape deadline")
        eval_timeout = min(5.0, rem)
        nav_seq_before = int(getattr(cdp, "nav_seq", 0) or 0)
        status_before = int(getattr(cdp, "main_status", 0) or 0)
        headers_before = dict(getattr(cdp, "main_headers", None) or {})
        cdp_url_before = str(getattr(cdp, "final_url", "") or "")

        parsed: dict[str, Any] | None = None
        try:
            res = cdp.call(
                "Runtime.evaluate",
                {"expression": RENDERED_SNAPSHOT_CDP_JS, "returnByValue": True},
                timeout_sec=eval_timeout,
            )
            raw_val = (res.get("result") or {}).get("value")
            parsed = parse_rendered_snapshot_payload(raw_val)
        except Exception as exc:
            if attempt == 0 and is_navigation_in_flight_error(exc) and (deadline - time.monotonic()) > 0.2:
                cdp.drain_events(min(deadline, time.monotonic() + 0.25))
                continue
            parsed = None

        if parsed is None:
            rem_html = deadline - time.monotonic()
            if rem_html <= 0:
                raise TimeoutError("chrome-cdp snapshot exceeded scrape deadline")
            html_res = cdp.call(
                "Runtime.evaluate",
                {"expression": "document.documentElement ? document.documentElement.outerHTML : ''", "returnByValue": True},
                timeout_sec=min(5.0, rem_html),
            )
            url_val = ""
            rem_url = deadline - time.monotonic()
            if rem_url > 0:
                try:
                    url_res = cdp.call(
                        "Runtime.evaluate",
                        {"expression": "window.location.href", "returnByValue": True},
                        timeout_sec=min(5.0, rem_url),
                    )
                    url_val = str((url_res.get("result") or {}).get("value") or "").strip()
                    if url_val.lower().startswith("chrome-error://"):
                        url_val = ""
                except Exception:
                    url_val = ""
            title_val = ""
            rem_title = deadline - time.monotonic()
            if rem_title > 0:
                try:
                    title_res = cdp.call(
                        "Runtime.evaluate",
                        {"expression": "document.title", "returnByValue": True},
                        timeout_sec=min(5.0, rem_title),
                    )
                    title_val = str((title_res.get("result") or {}).get("value") or "")
                except Exception:
                    title_val = ""
            parsed = {
                "html": str((html_res.get("result") or {}).get("value") or ""),
                "inner_text": "",
                "inner_text_len": 0,
                "has_inner_text": False,
                "title": title_val,
                "url": url_val,
            }

        nav_seq_after = int(getattr(cdp, "nav_seq", 0) or 0)
        if nav_seq_after != nav_seq_before and attempt == 0 and (deadline - time.monotonic()) > 0.2:
            continue
        return {
            **parsed,
            "status": status_before,
            "headers": headers_before,
            "cdp_url": cdp_url_before,
            "nav_seq": nav_seq_before,
            "nav_drifted": nav_seq_after != nav_seq_before,
        }
    raise TimeoutError("chrome-cdp snapshot failed to stabilize within scrape deadline")


def _capture_cdp_screenshot_and_sync(
    cdp: Any,
    req: ScrapeRequest,
    snap: dict[str, Any],
    deadline: float,
) -> tuple[bytes | None, dict[str, Any]]:
    """Capture optional screenshot and re-read an atomic post-screenshot snapshot
    so screenshot, DOM, innerText, title, URL, status, and headers describe the same frame."""
    pre_shot_nav_seq = int(snap.get("nav_seq") or 0)
    pre_shot_url = str(snap.get("cdp_url") or snap.get("url") or "")
    screenshot_bytes: bytes | None = None
    screenshot_attempted = False
    screenshot_retried = False
    if req.capture_screenshot:
        for attempt in range(2):
            rem_shot = deadline - time.monotonic()
            if rem_shot <= 0.25:
                break
            screenshot_attempted = True
            try:
                shot_res = cdp.call(
                    "Page.captureScreenshot",
                    {"format": "png", "fromSurface": True},
                    timeout_sec=min(5.0, rem_shot),
                )
                shot_b64 = shot_res.get("data")
                if isinstance(shot_b64, str) and shot_b64:
                    screenshot_bytes = base64.b64decode(shot_b64)
                break
            except Exception as exc:
                if (
                    attempt == 0
                    and is_navigation_in_flight_error(exc)
                    and (deadline - time.monotonic()) > 0.4
                ):
                    screenshot_retried = True
                    cdp.drain_events(min(deadline - 0.2, time.monotonic() + 1.0))
                    continue
                screenshot_bytes = None
                break

    seq_after_shot = int(getattr(cdp, "nav_seq", 0) or 0)
    url_after_shot = str(getattr(cdp, "final_url", "") or "")
    nav_shifted = seq_after_shot != pre_shot_nav_seq
    url_shifted = bool(url_after_shot and url_after_shot != "about:blank" and url_after_shot != pre_shot_url)
    shot_drifted = nav_shifted or url_shifted or screenshot_retried
    post_sync_ok = False

    if (screenshot_attempted or nav_shifted or url_shifted) and (deadline - time.monotonic()) > 0.15:
        refresh_seq_before = int(getattr(cdp, "nav_seq", 0) or 0)
        try:
            post_snap = _read_cdp_snapshot(cdp, deadline)
            refresh_seq_after = int(getattr(cdp, "nav_seq", 0) or 0)
            has_content = bool(post_snap.get("html") or post_snap.get("has_inner_text"))
            crossed_nav_during_refresh = (
                refresh_seq_after != refresh_seq_before
                or int(post_snap.get("nav_seq") or 0) != refresh_seq_after
                or bool(post_snap.get("nav_drifted"))
            )
            if has_content and not crossed_nav_during_refresh:
                snap = post_snap
                post_sync_ok = refresh_seq_after == seq_after_shot
            elif has_content and not bool(post_snap.get("nav_drifted")):
                snap = post_snap
                post_sync_ok = False
        except Exception:
            post_sync_ok = False

    if screenshot_bytes is not None:
        if shot_drifted and not post_sync_ok:
            screenshot_bytes = None
        elif int(snap.get("nav_seq") or 0) != seq_after_shot:
            screenshot_bytes = None
    return screenshot_bytes, snap


def _terminate_proc_group(proc: subprocess.Popen[Any]) -> None:
    """Terminate the entire process group unconditionally so surviving Chromium
    renderers/GPU children never outlive a leader that already exited."""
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
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            pass
    else:
        time.sleep(0.1)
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
    user_data_dir = tempfile.mkdtemp(prefix="proxier-chrome-cdp-")

    proxy_cfg = parse_proxy_url(req.proxy_url)
    proxy_server = ""
    proxy_auth: tuple[str, str] | None = None

    cmd = [
        CHROMIUM_BIN,
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={port}",
        "--window-size=1280,720",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        f"--user-data-dir={user_data_dir}",
        "about:blank",
    ]
    if proxy_cfg:
        proxy_server = proxy_cfg["server"]
        cmd.append(f"--proxy-server={proxy_server}")
        cmd.append("--proxy-bypass-list=<-loopback>")
        if "username" in proxy_cfg or "password" in proxy_cfg:
            proxy_auth = (proxy_cfg.get("username", ""), proxy_cfg.get("password", ""))

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    ws: websocket.WebSocket | None = None
    try:
        ws_url = _wait_for_cdp_target(port, min(deadline, time.monotonic() + 10.0))
        ws = websocket.create_connection(ws_url, timeout=max(2.0, deadline - time.monotonic()))
        cdp = _CDPSession(ws, proxy_server=proxy_server, proxy_auth=proxy_auth)

        cdp.call("Page.enable", timeout_sec=5.0)
        cdp.call("Network.enable", timeout_sec=5.0)
        cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": 1280, "height": 720, "deviceScaleFactor": 1, "mobile": False},
            timeout_sec=5.0,
        )
        frame_tree = cdp.call("Page.getFrameTree", timeout_sec=5.0)
        root_frame = (frame_tree.get("frameTree") or {}).get("frame") or {}
        if root_frame.get("id"):
            cdp.main_frame_id = str(root_frame["id"])

        if proxy_auth is not None:
            cdp.call("Fetch.enable", {"handleAuthRequests": True}, timeout_sec=5.0)

        reserve_sec = min(2.0, timeout_sec * 0.15)
        nav_deadline = min(deadline, max(time.monotonic(), deadline - reserve_sec))
        nav_budget = nav_deadline - time.monotonic()
        if nav_budget <= 0:
            raise TimeoutError("chrome-cdp scrape exceeded timeout_ms before navigation")
        nav_res = cdp.call("Page.navigate", {"url": req.url}, timeout_sec=nav_budget)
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
        if nav_res.get("frameId"):
            cdp.main_frame_id = str(nav_res["frameId"])
        cdp.wait_for_load(nav_deadline)

        # Brief post-load settle while servicing CDP/Fetch events.
        post_load_end = min(deadline - 1.5, time.monotonic() + 1.5)
        if post_load_end > time.monotonic():
            cdp.drain_events(post_load_end)

        snap = _read_cdp_snapshot(cdp, deadline)

        # Bounded challenge-settle loop (up to 12s within timeout_ms) while servicing Fetch/Network events.
        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            snap["status"],
            snap["headers"],
            snap["title"],
            snap["html"],
            snap["inner_text"] if snap["has_inner_text"] else None,
        ):
            cdp.drain_events(min(settle_deadline, time.monotonic() + 1.0))
            try:
                snap = _read_cdp_snapshot(cdp, deadline)
            except Exception:
                continue

        screenshot_bytes, snap = _capture_cdp_screenshot_and_sync(cdp, req, snap, deadline)

        html_text = str(snap["html"] or "")
        headers_subset = filter_headers_subset(snap["headers"], req.proxy_url)
        cdp_url = str(snap.get("cdp_url") or "").strip()
        cur_url = str(snap["url"] or "").strip()
        if cdp_url.lower().startswith("chrome-error://"):
            final_url = cdp_url
        elif cur_url and cur_url != "about:blank" and not cur_url.lower().startswith("chrome-error://"):
            final_url = cur_url
        else:
            final_url = cdp_url or req.url

        has_inner_text = bool(snap["has_inner_text"])
        if has_inner_text:
            visible_text_sample = str(snap["inner_text"] or "")
            visible_text_chars = int(snap.get("inner_text_len") or len(visible_text_sample))
        else:
            _, visible_text_sample, visible_text_chars = extract_html_metadata_with_count(html_text)

        return ScrapeResult(
            http_status=int(snap["status"]),
            final_url=final_url,
            title=str(snap["title"] or ""),
            content_type=headers_subset.get("content-type", ""),
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            visible_text_sample=visible_text_sample,
            visible_text_chars=visible_text_chars,
            visible_text_is_rendered=has_inner_text,
            headers_subset=headers_subset,
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )
    finally:
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        _terminate_proc_group(proc)
        shutil.rmtree(user_data_dir, ignore_errors=True)


if __name__ == "__main__":
    serve_adapter(
        "chrome-cdp",
        scrape,
        supports_screenshots=True,
        tool_version=resolve_command_version([CHROMIUM_BIN, "--version"]),
    )
