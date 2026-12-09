"""Crawlee (Python) PlaywrightCrawler adapter."""

from __future__ import annotations

import asyncio
from datetime import timedelta
import os
import time
from typing import Any

from crawlee import Request
from crawlee.configuration import Configuration
from crawlee.crawlers import (
    PlaywrightCrawler,
    PlaywrightCrawlingContext,
    PlaywrightPreNavCrawlingContext,
)
from crawlee.events import LocalEventManager
from crawlee.proxy_configuration import ProxyConfiguration
from crawlee.request_loaders import RequestList
from crawlee.statistics import Statistics
from crawlee.storage_clients import MemoryStorageClient

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    attach_main_frame_response_tracker,
    navigate_and_capture_playwright_async,
    resolve_package_version,
    serve_adapter,
)

_ALL_NON_BLOCKING_STATUSES = [401, 403, 405, 429, 500, 502, 503, 504]


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec
    outcome: dict[str, Any] = {}
    tracker_holder: dict[str, Any] = {"tracker": None, "page": None}

    memory_mbytes = int(os.environ.get("CRAWLEE_MEMORY_MBYTES", "1800") or "1800")
    config = Configuration(purge_on_start=False, memory_mbytes=memory_mbytes)
    storage_client = MemoryStorageClient()
    event_manager = LocalEventManager.from_config(config)
    # Validate the URL eagerly via Request.from_url() before handing it to an
    # ephemeral per-scrape RequestList (which silently skips invalid string URLs),
    # so repeat URLs are never deduplicated, malformed URLs fail immediately with
    # Crawlee's validation error, and queue state never accumulates over time.
    request_manager = RequestList([Request.from_url(req.url)])
    statistics = Statistics.with_default_state(
        persistence_enabled=False,
        save_error_snapshots=False,
    )
    proxy_configuration = (
        ProxyConfiguration(proxy_urls=[req.proxy_url]) if req.proxy_url else None
    )

    crawler = PlaywrightCrawler(
        headless=True,
        browser_type="chromium",
        max_request_retries=0,
        use_session_pool=False,
        retry_on_blocked=False,
        ignore_http_error_status_codes=_ALL_NON_BLOCKING_STATUSES,
        navigation_timeout=timedelta(seconds=timeout_sec),
        request_handler_timeout=timedelta(seconds=timeout_sec + 15.0),
        proxy_configuration=proxy_configuration,
        configuration=config,
        event_manager=event_manager,
        storage_client=storage_client,
        request_manager=request_manager,
        statistics=statistics,
        goto_options={"wait_until": "load"},
        browser_new_context_options={
            "viewport": {"width": 1280, "height": 720},
        },
        browser_launch_options={
            "args": ["--no-sandbox", "--disable-dev-shm-usage"],
        },
    )

    @crawler.pre_navigation_hook
    async def _pre_nav(context: PlaywrightPreNavCrawlingContext) -> None:
        tracker_holder["page"] = context.page
        tracker_holder["tracker"] = attach_main_frame_response_tracker(context.page)

    @crawler.router.default_handler
    async def request_handler(context: PlaywrightCrawlingContext) -> None:
        outcome["result"] = await navigate_and_capture_playwright_async(
            context.page,
            req,
            skip_goto=True,
            initial_response=context.response,
            tracker=tracker_holder["tracker"],
            deadline=deadline,
        )

    async def _capture_from_error_context(context: Any, error: Exception) -> None:
        if "result" in outcome:
            return
        page = getattr(context, "page", None) or tracker_holder.get("page")
        tracker = tracker_holder.get("tracker")
        response = getattr(context, "response", None)
        if page is not None and tracker is not None and int(tracker.get("status") or 0) > 0:
            try:
                outcome["result"] = await navigate_and_capture_playwright_async(
                    page,
                    req,
                    skip_goto=True,
                    initial_response=response,
                    tracker=tracker,
                    deadline=deadline,
                )
                return
            except Exception:
                pass
        outcome["error"] = error

    @crawler.error_handler
    async def _on_error(context: Any, error: Exception) -> None:
        await _capture_from_error_context(context, error)

    @crawler.failed_request_handler
    async def _on_failed(context: Any, error: Exception) -> None:
        await _capture_from_error_context(context, error)

    await crawler.run(purge_request_queue=False)

    if "result" in outcome:
        return outcome["result"]
    if "error" in outcome:
        raise outcome["error"]
    raise RuntimeError("crawlee-python completed without capturing a response")


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("crawlee-python", scrape, supports_screenshots=True, tool_version=resolve_package_version("crawlee"))
