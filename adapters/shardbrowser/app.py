"""ShardBrowser (shardx) stealth Chromium adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
import shutil
import tempfile
from typing import Any

from shardx import ShardX, async_playwright

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    navigate_and_capture_playwright_async,
    resolve_package_version,
    serve_adapter,
)

PREFERRED_PROFILE = "win-rtx4060"


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    temp_profile_root = tempfile.mkdtemp(prefix="proxier-shardbrowser-")
    sdk = ShardX(profiles_dir=temp_profile_root)
    bsess: Any = None

    try:
        profile_ids = sdk.list_profiles()
        fingerprint: str | None = (
            PREFERRED_PROFILE if PREFERRED_PROFILE in profile_ids else None
        )

        launch_kwargs: dict[str, Any] = {
            "cdp": True,
            "headless": False,
            "extra_args": ["--no-sandbox", "--disable-dev-shm-usage"],
            "user_data_dir": temp_profile_root,
        }
        if req.proxy_url:
            launch_kwargs["proxy"] = req.proxy_url

        # Launch explicitly and guarantee bsess.stop() runs in finally even if
        # CDP attachment fails, before removing temp_profile_root.
        bsess = sdk.launch(fingerprint, **launch_kwargs)
        if not getattr(bsess, "cdp_url", None):
            raise RuntimeError("CDP endpoint unavailable — shardx failed to expose remote-debugging port")

        async with async_playwright() as pw:
            browser = await asyncio.wait_for(
                pw.chromium.connect_over_cdp(bsess.cdp_url),
                timeout=min(15.0, max(5.0, req.timeout_ms / 1000.0)),
            )
            try:
                context = browser.contexts[0] if browser.contexts else await browser.new_context(
                    ignore_https_errors=True,
                )
                page = await context.new_page()
                return await navigate_and_capture_playwright_async(page, req)
            finally:
                try:
                    await browser.close()
                except Exception:
                    pass
    finally:
        if bsess is not None:
            try:
                bsess.stop()
            except Exception:
                pass
        shutil.rmtree(temp_profile_root, ignore_errors=True)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("shardbrowser", scrape, supports_screenshots=True, tool_version=resolve_package_version("shardx"))
