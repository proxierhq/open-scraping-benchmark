"""Zendriver pure CDP stealth browser adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
import base64
from typing import Any

import zendriver as zd
from zendriver import cdp

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    resolve_package_version,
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
        # Open an isolated blank tab first so we can attach CDP Network listeners BEFORE navigating.
        if req.proxy_url:
            page = await asyncio.wait_for(
                browser.create_context(url="about:blank", proxy_server=req.proxy_url),
                timeout=timeout_sec,
            )
        else:
            page = await asyncio.wait_for(browser.get("about:blank"), timeout=timeout_sec)

        captured: dict[str, Any] = {"status": 0, "headers": {}, "main_frame_id": ""}

        try:
            await page.send(
                cdp.emulation.set_device_metrics_override(
                    width=1280,
                    height=720,
                    device_scale_factor=1,
                    mobile=False,
                )
            )
        except Exception:
            pass

        try:
            frame_tree = await page.send(cdp.page.get_frame_tree())
            frame = getattr(frame_tree, "frame", None)
            frame_id = getattr(frame, "id_", None) or getattr(frame, "id", None)
            if frame_id:
                captured["main_frame_id"] = str(frame_id)
        except Exception:
            pass

        await page.send(cdp.network.enable())

        async def _on_response(event: cdp.network.ResponseReceived) -> None:
            if not captured["main_frame_id"]:
                return
            res_type = str(getattr(event, "type_", "") or "").lower()
            if not res_type.endswith("document"):
                return
            frame_id = str(getattr(event, "frame_id", "") or "")
            if not frame_id or frame_id != captured["main_frame_id"]:
                return
            resp = getattr(event, "response", None)
            status = int(getattr(resp, "status", 0) or 0)
            if status > 0:
                captured["status"] = status
                captured["headers"] = getattr(resp, "headers", None) or {}

        page.add_handler(cdp.network.ResponseReceived, _on_response)

        await asyncio.wait_for(page.get(req.url), timeout=timeout_sec)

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

        headers_subset = filter_headers_subset(captured["headers"], req.proxy_url)
        content_type = headers_subset.get("content-type", "")
        if not content_type and html_text:
            content_type = "text/html; charset=utf-8"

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
