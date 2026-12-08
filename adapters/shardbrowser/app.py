"""ShardBrowser (shardx) stealth Chromium adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
import shutil
import tempfile
from typing import Any

from shardx import ShardX

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    resolve_package_version,
    serve_adapter,
)

PREFERRED_PROFILE = "win-rtx4060"


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    temp_profile_root = tempfile.mkdtemp(prefix="proxier-shardbrowser-")
    sdk = ShardX(profiles_dir=temp_profile_root)

    try:
        profile_ids = sdk.list_profiles()
        fingerprint: str | None = (
            PREFERRED_PROFILE if PREFERRED_PROFILE in profile_ids else None
        )

        session_kwargs: dict[str, Any] = {
            "headless": False,
            "extra_args": ["--no-sandbox", "--disable-dev-shm-usage"],
            "user_data_dir": temp_profile_root,
        }
        if req.proxy_url:
            session_kwargs["proxy"] = req.proxy_url

        async with sdk.session(fingerprint, **session_kwargs) as browser:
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
    finally:
        shutil.rmtree(temp_profile_root, ignore_errors=True)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("shardbrowser", scrape, supports_screenshots=True, tool_version=resolve_package_version("shardx"))
