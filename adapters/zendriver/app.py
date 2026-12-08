"""Zendriver pure CDP stealth browser adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any
from urllib.parse import urlparse

import zendriver as zd
from zendriver import cdp

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    looks_like_challenge,
    parse_proxy_url,
    resolve_package_version,
    serve_adapter,
)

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


def _matches_proxy_origin(auth_challenge: Any, proxy_server: str) -> bool:
    if not auth_challenge or not proxy_server:
        return False
    source = str(getattr(auth_challenge, "source", "") or "")
    if source.lower() != "proxy":
        return False
    proxy_hp = _parse_host_port(proxy_server)
    chal_hp = _parse_host_port(str(getattr(auth_challenge, "origin", "") or ""))
    if proxy_hp is None or chal_hp is None:
        return False
    return proxy_hp[1] is not None and chal_hp[1] is not None and proxy_hp == chal_hp


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec

    proxy_cfg = parse_proxy_url(req.proxy_url)
    proxy_server = proxy_cfg["server"] if proxy_cfg else ""
    proxy_auth: tuple[str, str] | None = None
    if proxy_cfg and ("username" in proxy_cfg or "password" in proxy_cfg):
        proxy_auth = (proxy_cfg.get("username", ""), proxy_cfg.get("password", ""))

    browser_args = [
        "--window-size=1280,720",
        "--disable-dev-shm-usage",
        "--ignore-certificate-errors",
    ]
    if proxy_server:
        browser_args.append(f"--proxy-server={proxy_server}")
        browser_args.append("--proxy-bypass-list=<-loopback>")

    browser = await zd.start(
        headless=False,
        sandbox=False,
        browser_args=browser_args,
    )
    try:
        page = await asyncio.wait_for(
            browser.get("about:blank"),
            timeout=min(10.0, max(2.0, deadline - time.monotonic())),
        )

        captured: dict[str, Any] = {
            "status": 0,
            "headers": {},
            "url": "",
            "main_frame_id": "",
            "nav_seq": 0,
        }

        try:
            frame_tree = await page.send(cdp.page.get_frame_tree())
            frame = getattr(frame_tree, "frame", None)
            frame_id = getattr(frame, "id_", None) or getattr(frame, "id", None)
            if frame_id:
                captured["main_frame_id"] = str(frame_id)
        except Exception:
            pass

        await page.send(cdp.network.enable())

        if proxy_auth is not None:
            async def _on_paused(event: cdp.fetch.RequestPaused) -> None:
                try:
                    await page.send(cdp.fetch.continue_request(request_id=event.request_id))
                except Exception:
                    pass

            async def _on_auth(event: cdp.fetch.AuthRequired) -> None:
                try:
                    challenge = getattr(event, "auth_challenge", None)
                    if _matches_proxy_origin(challenge, proxy_server):
                        resp = cdp.fetch.AuthChallengeResponse(
                            response="ProvideCredentials",
                            username=proxy_auth[0],
                            password=proxy_auth[1],
                        )
                    elif str(getattr(challenge, "source", "") or "").lower() == "proxy":
                        resp = cdp.fetch.AuthChallengeResponse(response="CancelAuth")
                    else:
                        resp = cdp.fetch.AuthChallengeResponse(response="Default")
                    await page.send(
                        cdp.fetch.continue_with_auth(
                            request_id=event.request_id,
                            auth_challenge_response=resp,
                        )
                    )
                except Exception:
                    pass

            page.add_handler(cdp.fetch.RequestPaused, _on_paused)
            page.add_handler(cdp.fetch.AuthRequired, _on_auth)
            await page.send(cdp.fetch.enable(handle_auth_requests=True))

        async def _on_response(event: cdp.network.ResponseReceived) -> None:
            res_type = str(getattr(event, "type_", "") or "").lower()
            if not res_type.endswith("document"):
                return
            frame_id = str(getattr(event, "frame_id", "") or "")
            if captured["main_frame_id"]:
                if frame_id and frame_id != captured["main_frame_id"]:
                    return
            elif frame_id:
                captured["main_frame_id"] = frame_id
            resp = getattr(event, "response", None)
            status = int(getattr(resp, "status", 0) or 0)
            if status > 0:
                captured["status"] = status
                raw_h = getattr(resp, "headers", None)
                captured["headers"] = dict(raw_h) if isinstance(raw_h, dict) else {}
                captured["url"] = str(getattr(resp, "url", "") or "")
                captured["nav_seq"] = int(captured["nav_seq"]) + 1

        page.add_handler(cdp.network.ResponseReceived, _on_response)

        nav_timeout = max(2.0, deadline - time.monotonic())
        try:
            await asyncio.wait_for(page.get(req.url), timeout=nav_timeout)
        except asyncio.TimeoutError:
            if int(captured["status"]) <= 0:
                raise

        try:
            await asyncio.wait_for(page.wait_for("body"), timeout=min(4.0, max(0.5, deadline - time.monotonic())))
        except Exception:
            pass

        async def _read_dom() -> tuple[str, str, str]:
            html_val = ""
            for _ in range(3):
                try:
                    html_val = str(
                        await asyncio.wait_for(page.get_content(), timeout=min(5.0, max(1.0, deadline - time.monotonic())))
                        or ""
                    )
                    break
                except Exception:
                    await asyncio.sleep(0.3)
            title_val = ""
            try:
                raw_t: Any = await asyncio.wait_for(page.evaluate("document.title"), timeout=2.0)
                if isinstance(raw_t, str):
                    title_val = raw_t
            except Exception:
                title_val = ""
            url_val = ""
            try:
                raw_u: Any = await asyncio.wait_for(page.evaluate("window.location.href"), timeout=2.0)
                if isinstance(raw_u, str):
                    url_val = raw_u
            except Exception:
                url_val = str(getattr(page, "url", "") or "")
            return html_val, title_val, url_val

        html_text, title, final_url = await _read_dom()

        # Bounded challenge-settle loop (up to 12s within timeout_ms).
        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            int(captured["status"]),
            captured["headers"],
            title,
            html_text,
        ):
            await asyncio.sleep(min(1.0, max(0.25, settle_deadline - time.monotonic())))
            html_text, title, final_url = await _read_dom()

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            try:
                shot_b64 = await asyncio.wait_for(page.screenshot_b64(format="png"), timeout=5.0)
                if shot_b64:
                    screenshot_bytes = base64.b64decode(shot_b64)
            except Exception:
                screenshot_bytes = None

        headers_subset = filter_headers_subset(captured["headers"], req.proxy_url)
        content_type = headers_subset.get("content-type", "")
        if not content_type and html_text:
            content_type = "text/html; charset=utf-8"

        if not final_url or final_url == "about:blank":
            final_url = str(captured["url"] or req.url)

        return ScrapeResult(
            http_status=int(captured["status"]),
            final_url=final_url,
            title=title,
            content_type=content_type,
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset=headers_subset,
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )
    finally:
        try:
            await browser.stop()
        except Exception:
            pass


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("zendriver", scrape, supports_screenshots=True, tool_version=resolve_package_version("zendriver"))
