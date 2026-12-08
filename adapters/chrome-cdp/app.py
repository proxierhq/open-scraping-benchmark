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
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    looks_like_challenge,
    parse_proxy_url,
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
                self.main_headers = resp.get("headers") or {}
                if resp.get("url"):
                    self.final_url = str(resp["url"])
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
        msg_id = self.send(method, params)
        deadline = time.monotonic() + max(0.5, timeout_sec)
        while time.monotonic() < deadline:
            remaining = max(0.1, deadline - time.monotonic())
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
        while time.monotonic() < deadline:
            if stop_predicate is not None and stop_predicate():
                return
            remaining = max(0.05, deadline - time.monotonic())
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

        nav_deadline = max(time.monotonic() + 2.0, deadline - min(2.0, timeout_sec * 0.15))
        nav_res = cdp.call("Page.navigate", {"url": req.url}, timeout_sec=max(2.0, nav_deadline - time.monotonic()))
        if nav_res.get("errorText"):
            err_txt = str(nav_res["errorText"])
            return ScrapeResult(
                http_status=0,
                final_url=req.url,
                error_kind="proxy_error" if "proxy" in err_txt.lower() or "tunnel" in err_txt.lower() else "network_error",
                error_message=scrub_proxy_credentials(err_txt, req.proxy_url),
            )
        if nav_res.get("frameId"):
            cdp.main_frame_id = str(nav_res["frameId"])
        cdp.wait_for_load(nav_deadline)

        # Brief post-load settle while servicing CDP/Fetch events.
        post_load_end = min(deadline - 1.5, time.monotonic() + 1.5)
        if post_load_end > time.monotonic():
            cdp.drain_events(post_load_end)

        def _read_dom() -> tuple[str, str, str]:
            eval_timeout = min(5.0, max(1.0, deadline - time.monotonic()))
            html_res = cdp.call(
                "Runtime.evaluate",
                {"expression": "document.documentElement ? document.documentElement.outerHTML : ''", "returnByValue": True},
                timeout_sec=eval_timeout,
            )
            url_res = cdp.call(
                "Runtime.evaluate",
                {"expression": "window.location.href", "returnByValue": True},
                timeout_sec=eval_timeout,
            )
            title_res = cdp.call(
                "Runtime.evaluate",
                {"expression": "document.title", "returnByValue": True},
                timeout_sec=eval_timeout,
            )
            return (
                str((html_res.get("result") or {}).get("value") or ""),
                str((url_res.get("result") or {}).get("value") or ""),
                str((title_res.get("result") or {}).get("value") or ""),
            )

        html_text, final_url, title = _read_dom()

        # Bounded challenge-settle loop (up to 12s within timeout_ms) while servicing Fetch/Network events.
        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            cdp.main_status,
            cdp.main_headers,
            title,
            html_text,
        ):
            cdp.drain_events(min(settle_deadline, time.monotonic() + 1.0))
            try:
                html_text, final_url, title = _read_dom()
            except Exception:
                continue

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            try:
                shot_res = cdp.call(
                    "Page.captureScreenshot",
                    {"format": "png", "fromSurface": True},
                    timeout_sec=5.0,
                )
                shot_b64 = shot_res.get("data")
                if isinstance(shot_b64, str) and shot_b64:
                    screenshot_bytes = base64.b64decode(shot_b64)
            except Exception:
                screenshot_bytes = None

        headers_subset = filter_headers_subset(cdp.main_headers, req.proxy_url)
        if not final_url or final_url == "about:blank":
            final_url = cdp.final_url or req.url

        return ScrapeResult(
            http_status=cdp.main_status,
            final_url=final_url,
            title=title,
            content_type=headers_subset.get("content-type", ""),
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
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
