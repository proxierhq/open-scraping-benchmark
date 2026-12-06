"""ShardBrowser (shardx) stealth Chromium adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
from typing import Any

from shardx import ShardX

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    serve_adapter,
)


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    sdk = ShardX()
    profile = sdk.create_profile("win-rtx4060")
    session_kwargs: dict[str, Any] = {"headless": False}
    if req.proxy_url:
        session_kwargs["proxy"] = req.proxy_url

    async with sdk.session(profile, **session_kwargs) as browser:
        context = browser.contexts[0] if browser.contexts else await browser.new_context()
        page = await context.new_page()
        await page.set_viewport_size({"width": 1280, "height": 720})

        response = await page.goto(req.url, wait_until="domcontentloaded", timeout=req.timeout_ms)

        settle_ms = min(3000, max(500, req.timeout_ms // 4))
        try:
            await page.wait_for_load_state("networkidle", timeout=settle_ms)
        except Exception:
            pass

        html_text = await page.content()
        try:
            title = await page.title()
        except Exception:
            title = ""
        headers_subset = filter_headers_subset(
            response.headers if response is not None else {},
            req.proxy_url,
        )

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            try:
                screenshot_bytes = await page.screenshot(
                    type="png",
                    full_page=False,
                    timeout=min(5000, req.timeout_ms),
                )
            except Exception:
                screenshot_bytes = None

        return ScrapeResult(
            http_status=response.status if response is not None else 0,
            final_url=page.url or req.url,
            title=title,
            content_type=headers_subset.get("content-type", ""),
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset=headers_subset,
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("shardbrowser", scrape, supports_screenshots=True)
