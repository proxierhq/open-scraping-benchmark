"""Clearcote browser adapter (keyless BSD-3 community open build, headed via Xvfb)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

from clearcote import launch

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    navigate_and_capture_playwright_sync,
    parse_proxy_url,
    resolve_package_version,
    serve_adapter,
)

# Clearcote keeps a module-level Playwright instance bound to the thread that
# first initializes it; execute every scrape on one persistent worker thread so
# the Playwright greenlet stays alive across consecutive HTTP requests.
_PW_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="clearcote-pw")


def _scrape_impl(req: ScrapeRequest) -> ScrapeResult:
    proxy_cfg = parse_proxy_url(req.proxy_url)
    launch_kwargs: dict[str, Any] = {
        "headless": False,
        "args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if proxy_cfg:
        launch_kwargs["proxy"] = proxy_cfg

    browser = launch(**launch_kwargs)
    context = None
    try:
        context = browser.new_context(
            no_viewport=True,
            ignore_https_errors=True,
        )
        page = context.new_page()
        return navigate_and_capture_playwright_sync(page, req)
    finally:
        if context is not None:
            try:
                context.close()
            except Exception:
                pass
        try:
            browser.close()
        except Exception:
            pass


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return _PW_EXECUTOR.submit(_scrape_impl, req).result()


if __name__ == "__main__":
    serve_adapter("clearcote", scrape, supports_screenshots=True, tool_version=resolve_package_version("clearcote"))
