"""Patchright stealth Chromium adapter (headed via Xvfb)."""

from __future__ import annotations

from typing import Any

from patchright.sync_api import sync_playwright

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    navigate_and_capture_playwright_sync,
    parse_proxy_url,
    resolve_package_version,
    serve_adapter,
)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    proxy_cfg = parse_proxy_url(req.proxy_url)
    launch_kwargs: dict[str, Any] = {
        "headless": False,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--window-size=1280,720",
        ],
    }
    if proxy_cfg:
        launch_kwargs["proxy"] = proxy_cfg

    with sync_playwright() as pw:
        browser = pw.chromium.launch(**launch_kwargs)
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


if __name__ == "__main__":
    serve_adapter("patchright", scrape, supports_screenshots=True, tool_version=resolve_package_version("patchright"))
