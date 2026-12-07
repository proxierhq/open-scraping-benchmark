"""Crawlee (Python) PlaywrightCrawler adapter."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from typing import Any

from crawlee.configuration import Configuration
from crawlee.crawlers import PlaywrightCrawler, PlaywrightCrawlingContext
from crawlee.proxy_configuration import ProxyConfiguration
from crawlee.storage_clients import MemoryStorageClient

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    resolve_package_version,
    serve_adapter,
)


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    outcome: dict[str, Any] = {}

    # Crawlee 1.11.5 uses an isolated in-memory MemoryStorageClient per attempt.
    config = Configuration(purge_on_start=True)
    storage_client = MemoryStorageClient()
    proxy_configuration = (
        ProxyConfiguration(proxy_urls=[req.proxy_url]) if req.proxy_url else None
    )

    crawler = PlaywrightCrawler(
        headless=True,
        browser_type="chromium",
        max_request_retries=0,
        request_handler_timeout=timedelta(seconds=timeout_sec + 5.0),
        proxy_configuration=proxy_configuration,
        configuration=config,
        storage_client=storage_client,
        browser_launch_options={
            "args": ["--no-sandbox", "--disable-dev-shm-usage"],
        },
    )

    @crawler.router.default_handler
    async def request_handler(context: PlaywrightCrawlingContext) -> None:
        page = context.page
        try:
            await page.set_viewport_size({"width": 1280, "height": 720})
        except Exception:
            pass

        html_text = await page.content()
        try:
            title = await page.title()
        except Exception:
            title = ""

        response = context.response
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

        outcome["result"] = ScrapeResult(
            http_status=response.status if response is not None else 0,
            final_url=page.url or req.url,
            title=title,
            content_type=headers_subset.get("content-type", ""),
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset=headers_subset,
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )

    await crawler.run([req.url])

    if "result" in outcome:
        return outcome["result"]
    raise RuntimeError("crawlee-python completed without capturing a response")


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("crawlee-python", scrape, supports_screenshots=True, tool_version=resolve_package_version("crawlee"))
