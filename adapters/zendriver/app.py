"""Zendriver pure CDP stealth browser adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
import base64
from typing import Any

import zendriver as zd

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    serve_adapter,
)


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    browser = await zd.start(
        headless=False,
        sandbox=False,
        browser_args=[
            "--window-size=1280,720",
            "--disable-dev-shm-usage",
        ],
    )
    try:
        if req.proxy_url:
            page = await asyncio.wait_for(
                browser.create_context(url=req.url, proxy_server=req.proxy_url),
                timeout=timeout_sec,
            )
        else:
            page = await asyncio.wait_for(browser.get(req.url), timeout=timeout_sec)

        try:
            await asyncio.wait_for(page.wait_for("body"), timeout=min(5.0, timeout_sec))
        except Exception:
            pass

        html_text = str(await asyncio.wait_for(page.get_content(), timeout=min(10.0, timeout_sec)) or "")
        final_url = str(getattr(page, "url", "") or req.url)

        title = ""
        try:
            raw_title: Any = await page.evaluate("document.title")
            if isinstance(raw_title, str):
                title = raw_title
        except Exception:
            title = ""

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            try:
                shot_b64 = await asyncio.wait_for(page.screenshot_b64(format="png"), timeout=5.0)
                if shot_b64:
                    screenshot_bytes = base64.b64decode(shot_b64)
            except Exception:
                screenshot_bytes = None

        http_status = 200 if html_text else 0
        return ScrapeResult(
            http_status=http_status,
            final_url=final_url,
            title=title,
            content_type="text/html; charset=utf-8" if html_text else "",
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset={"content-type": "text/html; charset=utf-8"} if html_text else {},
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
    serve_adapter("zendriver", scrape, supports_screenshots=True)
