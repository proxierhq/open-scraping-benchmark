"""Crawl4AI AsyncWebCrawler adapter (default headless Chromium)."""

from __future__ import annotations

import asyncio
import base64
from typing import Any

from crawl4ai import AsyncWebCrawler, BrowserConfig, CacheMode, CrawlerRunConfig

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    parse_proxy_url,
    resolve_package_version,
    serve_adapter,
)


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    proxy_cfg = parse_proxy_url(req.proxy_url)
    browser_kwargs: dict[str, Any] = {
        "browser_type": "chromium",
        "headless": True,
        "verbose": False,
        "viewport_width": 1280,
        "viewport_height": 720,
        "extra_args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if proxy_cfg:
        browser_kwargs["proxy_config"] = proxy_cfg

    browser_config = BrowserConfig(**browser_kwargs)
    run_config = CrawlerRunConfig(
        cache_mode=CacheMode.BYPASS,
        page_timeout=req.timeout_ms,
        screenshot=req.capture_screenshot,
        verbose=False,
    )

    async with AsyncWebCrawler(config=browser_config) as crawler:
        result = await crawler.arun(url=req.url, config=run_config)

    if not getattr(result, "success", False):
        return ScrapeResult(
            http_status=int(getattr(result, "status_code", 0) or 0),
            final_url=str(getattr(result, "url", "") or req.url),
            error_kind="scrape_error",
            error_message=str(getattr(result, "error_message", "") or "crawl4ai scrape failed"),
        )

    html_text = str(getattr(result, "html", "") or "")
    metadata = getattr(result, "metadata", None) or {}
    headers_subset = filter_headers_subset(
        getattr(result, "response_headers", None),
        req.proxy_url,
    )

    screenshot_bytes: bytes | None = None
    if req.capture_screenshot and getattr(result, "screenshot", None):
        try:
            screenshot_bytes = base64.b64decode(result.screenshot)
        except Exception:
            screenshot_bytes = None

    return ScrapeResult(
        http_status=int(getattr(result, "status_code", 0) or 0),
        final_url=str(getattr(result, "redirected_url", "") or getattr(result, "url", "") or req.url),
        title=str(metadata.get("title", "") or ""),
        content_type=headers_subset.get("content-type", ""),
        body_bytes=len(html_text.encode("utf-8", errors="replace")),
        headers_subset=headers_subset,
        html=html_text,
        screenshot_bytes=screenshot_bytes,
    )


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("crawl4ai", scrape, supports_screenshots=True, tool_version=resolve_package_version("crawl4ai"))
