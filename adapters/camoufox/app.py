"""Camoufox Firefox anti-detect adapter (headless='virtual', geoip, humanize)."""

from __future__ import annotations

import time
from typing import Any

from camoufox.sync_api import Camoufox

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    navigate_and_capture_playwright_sync,
    parse_proxy_url,
    resolve_package_version,
    serve_adapter,
)


def _is_transient_geoip_error(exc: BaseException) -> bool:
    msg = f"{type(exc).__name__} {exc}".lower()
    return any(tok in msg for tok in ("geoip", "proxy", "502", "503", "timed out", "connection"))


def scrape(req: ScrapeRequest) -> ScrapeResult:
    proxy_cfg = parse_proxy_url(req.proxy_url)
    launch_kwargs: dict[str, Any] = {
        "headless": "virtual",
        "humanize": True,
    }
    if proxy_cfg:
        launch_kwargs["proxy"] = proxy_cfg
        launch_kwargs["geoip"] = True

    deadline = time.monotonic() + max(5.0, req.timeout_ms / 1000.0)
    last_exc: BaseException | None = None

    for attempt in range(2):
        try:
            with Camoufox(**launch_kwargs) as browser:
                # Call browser.new_page() directly so Camoufox preserves fpgen's
                # matched screen/viewport/locale/timezone fingerprint intact.
                page = browser.new_page()
                rem_ms = max(1000, int((deadline - time.monotonic()) * 1000))
                attempt_req = ScrapeRequest(
                    url=req.url,
                    proxy_url=req.proxy_url,
                    timeout_ms=rem_ms,
                    capture_screenshot=req.capture_screenshot,
                )
                return navigate_and_capture_playwright_sync(page, attempt_req)
        except Exception as exc:
            last_exc = exc
            remaining = deadline - time.monotonic()
            if attempt == 0 and proxy_cfg and _is_transient_geoip_error(exc) and remaining > 10.0:
                time.sleep(0.5)
                continue
            raise

    assert last_exc is not None
    raise last_exc


if __name__ == "__main__":
    serve_adapter("camoufox", scrape, supports_screenshots=True, tool_version=resolve_package_version("camoufox"))
