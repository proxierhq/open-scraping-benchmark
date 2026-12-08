"""Clearcote browser adapter (keyless BSD-3 community open build, headed via Xvfb)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

from clearcote import launch

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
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
    try:
        context = browser.new_context(
            viewport={"width": 1280, "height": 720},
            ignore_https_errors=True,
        )
        page = context.new_page()
        response = page.goto(req.url, wait_until="domcontentloaded", timeout=req.timeout_ms)

        settle_ms = min(3000, max(500, req.timeout_ms // 4))
        try:
            page.wait_for_load_state("networkidle", timeout=settle_ms)
        except Exception:
            pass

        html_text = page.content()
        try:
            title = page.title()
        except Exception:
            title = ""
        headers_subset = filter_headers_subset(
            response.headers if response is not None else {},
            req.proxy_url,
        )

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            try:
                screenshot_bytes = page.screenshot(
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
        browser.close()


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return _PW_EXECUTOR.submit(_scrape_impl, req).result()


if __name__ == "__main__":
    serve_adapter("clearcote", scrape, supports_screenshots=True, tool_version=resolve_package_version("clearcote"))
