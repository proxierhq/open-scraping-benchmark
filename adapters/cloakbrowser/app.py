"""CloakBrowser (0.6.5 keyless release; MIT wrapper, proprietary binary) stealth Chromium adapter (headed via Xvfb)."""

from __future__ import annotations

import os
import sys
import time
from typing import Any

# Freeze binary selection strictly to the build-time cloakbrowser 0.6.5 binary;
# never allow environment overrides or background auto-upgrades at runtime.
os.environ["CLOAKBROWSER_AUTO_UPDATE"] = "false"

from cloakbrowser import launch
from cloakbrowser.config import get_chromium_version

_PINNED_CHROMIUM_VERSION = get_chromium_version()
os.environ["CLOAKBROWSER_VERSION"] = _PINNED_CHROMIUM_VERSION

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    navigate_and_capture_playwright_sync,
    resolve_package_version,
    run_scrape_in_subprocess,
    run_worker_cli,
    serve_adapter,
)


def _is_transient_geoip_error(exc: BaseException) -> bool:
    msg = f"{type(exc).__name__} {exc}".lower()
    return "geoip" in msg or "egress ip" in msg or "502" in msg


def _scrape_in_worker(req: ScrapeRequest) -> ScrapeResult:
    launch_kwargs: dict[str, Any] = {
        "headless": False,
        "humanize": True,
        "args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if req.proxy_url:
        launch_kwargs["proxy"] = req.proxy_url
        launch_kwargs["geoip"] = True

    deadline = time.monotonic() + max(0.05, req.timeout_ms / 1000.0)
    last_exc: BaseException | None = None

    for attempt in range(2):
        browser = None
        try:
            browser = launch(**launch_kwargs)
            # Call browser.new_page() directly to preserve CloakBrowser's native
            # fingerprint viewport, locale, and timezone without overriding them.
            page = browser.new_page()
            rem_ms = int((deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                raise TimeoutError(f"cloakbrowser exceeded timeout_ms={req.timeout_ms}")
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
            if attempt == 0 and req.proxy_url and _is_transient_geoip_error(exc) and remaining > 10.0:
                time.sleep(0.5)
                continue
            raise
        finally:
            if browser is not None:
                try:
                    browser.close()
                except Exception:
                    pass

    assert last_exc is not None
    raise last_exc


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return run_scrape_in_subprocess(
        os.path.abspath(__file__),
        req,
        adapter_slug="cloakbrowser",
        grace_sec=8.0,
    )


if __name__ == "__main__":
    if "--worker" in sys.argv:
        raise SystemExit(run_worker_cli(_scrape_in_worker))
    serve_adapter("cloakbrowser", scrape, supports_screenshots=True, tool_version=resolve_package_version("cloakbrowser"))
