"""Camoufox Firefox anti-detect adapter (headless='virtual', geoip, humanize)."""

from __future__ import annotations

import os
import sys
import time
from typing import Any

from camoufox.sync_api import Camoufox

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    navigate_and_capture_playwright_sync,
    parse_proxy_url,
    resolve_package_version,
    run_scrape_in_subprocess,
    run_worker_cli,
    serve_adapter,
)


def _is_transient_geoip_error(exc: BaseException) -> bool:
    msg = f"{type(exc).__name__} {exc}".lower()
    return any(tok in msg for tok in ("geoip", "proxy", "502", "503", "timed out", "connection"))


def _scrape_in_worker(req: ScrapeRequest) -> ScrapeResult:
    proxy_cfg = parse_proxy_url(req.proxy_url)
    launch_kwargs: dict[str, Any] = {
        "headless": "virtual",
        "humanize": True,
    }
    if proxy_cfg:
        launch_kwargs["proxy"] = proxy_cfg
        launch_kwargs["geoip"] = True

    deadline = time.monotonic() + max(0.05, req.timeout_ms / 1000.0)
    last_exc: BaseException | None = None

    for attempt in range(2):
        try:
            with Camoufox(**launch_kwargs) as browser:
                # Call browser.new_page() directly so Camoufox preserves fpgen's
                # matched screen/viewport/locale/timezone fingerprint intact.
                page = browser.new_page()
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    raise TimeoutError(f"camoufox exceeded timeout_ms={req.timeout_ms}")
                attempt_req = ScrapeRequest(
                    url=req.url,
                    proxy_url=req.proxy_url,
                    timeout_ms=rem_ms,
                    capture_screenshot=req.capture_screenshot,
                )
                return navigate_and_capture_playwright_sync(page, attempt_req, deadline=deadline)
        except Exception as exc:
            last_exc = exc
            remaining = deadline - time.monotonic()
            if attempt == 0 and proxy_cfg and _is_transient_geoip_error(exc) and remaining > 10.0:
                time.sleep(0.5)
                continue
            raise

    assert last_exc is not None
    raise last_exc


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return run_scrape_in_subprocess(
        os.path.abspath(__file__),
        req,
        adapter_slug="camoufox",
        grace_sec=8.0,
    )


if __name__ == "__main__":
    if "--worker" in sys.argv:
        raise SystemExit(run_worker_cli(_scrape_in_worker))
    serve_adapter("camoufox", scrape, supports_screenshots=True, tool_version=resolve_package_version("camoufox"))
