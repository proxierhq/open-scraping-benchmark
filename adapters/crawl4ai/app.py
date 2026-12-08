"""Crawl4AI AsyncWebCrawler adapter (default headless Chromium)."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any

from crawl4ai import AsyncWebCrawler, BrowserConfig, CacheMode, CrawlerRunConfig

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    ScrapeRequest,
    ScrapeResult,
    attach_main_frame_response_tracker,
    classify_error_kind,
    filter_headers_subset,
    looks_like_challenge,
    parse_proxy_url,
    resolve_package_version,
    safe_page_content_async,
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
        "ignore_https_errors": True,
        "extra_args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if proxy_cfg:
        browser_kwargs["proxy_config"] = proxy_cfg

    browser_config = BrowserConfig(**browser_kwargs)
    run_config = CrawlerRunConfig(
        cache_mode=CacheMode.BYPASS,
        wait_until="load",
        page_timeout=req.timeout_ms,
        delay_before_return_html=0.5,
        screenshot=req.capture_screenshot,
        verbose=False,
    )

    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec
    tracker_holder: dict[str, Any] = {"tracker": None}

    async def _before_goto(page: Any, context: Any, url: str, **kwargs: Any) -> Any:
        tracker_holder["tracker"] = attach_main_frame_response_tracker(page)
        return page

    async def _after_goto(page: Any, context: Any, url: str, response: Any, **kwargs: Any) -> Any:
        state = tracker_holder.get("tracker")
        if state is None:
            return page
        rem_ms = int((deadline - time.monotonic()) * 1000)
        if rem_ms > 1500:
            try:
                await page.wait_for_load_state("networkidle", timeout=min(3000, max(500, rem_ms // 4)))
            except Exception:
                pass
        try:
            html_now = await safe_page_content_async(page, retries=3)
        except Exception:
            return page
        try:
            title_now = str(await page.title() or "")
        except Exception:
            title_now = ""
        status_now = int(state.get("status") or 0) or int(getattr(response, "status", 0) or 0)
        headers_now = state.get("headers") or (getattr(response, "headers", None) if response is not None else {}) or {}

        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(status_now, headers_now, title_now, html_now):
            prev_seq = int(state.get("nav_seq") or 0)
            step_ms = max(200, min(1000, int((settle_deadline - time.monotonic()) * 1000)))
            try:
                await page.wait_for_timeout(step_ms)
            except Exception:
                await asyncio.sleep(step_ms / 1000.0)
            if int(state.get("nav_seq") or 0) > prev_seq:
                load_rem = int((settle_deadline - time.monotonic()) * 1000)
                if load_rem > 300:
                    try:
                        await page.wait_for_load_state("load", timeout=min(3000, load_rem))
                    except Exception:
                        pass
            try:
                html_now = await safe_page_content_async(page, retries=3)
            except Exception:
                continue
            try:
                title_now = str(await page.title() or "")
            except Exception:
                title_now = ""
            status_now = int(state.get("status") or 0) or status_now
            headers_now = state.get("headers") or headers_now
        return page

    crawler = AsyncWebCrawler(config=browser_config)
    try:
        strategy = getattr(crawler, "crawler_strategy", None)
        if strategy is not None and hasattr(strategy, "set_hook"):
            strategy.set_hook("before_goto", _before_goto)
            strategy.set_hook("after_goto", _after_goto)

        await crawler.start()
        result = await asyncio.wait_for(
            crawler.arun(url=req.url, config=run_config),
            timeout=timeout_sec + 10.0,
        )
    finally:
        try:
            await crawler.close()
        except Exception:
            pass

    tracker = tracker_holder.get("tracker") or {}
    final_status = int(tracker.get("status") or 0) or int(getattr(result, "status_code", 0) or 0)
    raw_headers = tracker.get("headers") or getattr(result, "response_headers", None) or {}
    headers_subset = filter_headers_subset(raw_headers, req.proxy_url)

    html_text = str(getattr(result, "html", "") or "")
    metadata = getattr(result, "metadata", None) or {}
    final_url = str(
        getattr(result, "redirected_url", "")
        or tracker.get("url")
        or getattr(result, "url", "")
        or req.url
    )

    screenshot_bytes: bytes | None = None
    if req.capture_screenshot and getattr(result, "screenshot", None):
        try:
            screenshot_bytes = base64.b64decode(result.screenshot)
        except Exception:
            screenshot_bytes = None

    # Crawl4AI sets success=False when its built-in anti-bot heuristic sees a 403/429/WAF page
    # even though the HTTP response and HTML were cleanly captured. Always hand captured HTTP
    # responses/HTML to the benchmark verdict engine instead of reporting a harness scrape_error.
    if not getattr(result, "success", False) and final_status <= 0 and not html_text.strip():
        err_msg = str(getattr(result, "error_message", "") or "crawl4ai scrape failed")
        err_kind = classify_error_kind(RuntimeError(err_msg))
        return ScrapeResult(
            http_status=0,
            final_url=final_url,
            error_kind=err_kind,
            error_message=err_msg,
        )

    return ScrapeResult(
        http_status=final_status,
        final_url=final_url,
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
