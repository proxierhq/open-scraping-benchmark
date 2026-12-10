"""ShardBrowser (shardx 2.x) stealth Chromium adapter (headed via Xvfb, auto geo/locale/timezone)."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from typing import Any

from patchright.sync_api import sync_playwright
from shardx import ShardX

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    navigate_and_capture_playwright_sync,
    resolve_package_version,
    run_scrape_in_subprocess,
    run_worker_cli,
    serve_adapter,
)

SHARDX_CACHE = os.environ.get("SHARDX_CACHE", "/opt/shardx")


def _scrape_in_worker(req: ScrapeRequest) -> ScrapeResult:
    deadline = time.monotonic() + max(0.05, req.timeout_ms / 1000.0)
    inherited_profiles_dir = os.environ.get("SHARDX_ATTEMPT_PROFILES_DIR", "").strip()
    owns_profiles_dir = not inherited_profiles_dir
    attempt_profiles_dir = (
        inherited_profiles_dir
        if inherited_profiles_dir
        else tempfile.mkdtemp(prefix="shardx-attempt-")
    )

    bsess: Any = None
    try:
        sdk = ShardX(cache_dir=SHARDX_CACHE, profiles_dir=attempt_profiles_dir)
        profile = sdk.create_profile(platform="Windows")
        if req.proxy_url:
            profile = profile.with_override(
                timezone="auto",
                navigator={"language": "auto"},
                geolocation={"mode": "auto"},
            )

        launch_kwargs: dict[str, Any] = {
            "cdp": True,
            "headless": False,
            "extra_args": ["--no-sandbox", "--disable-dev-shm-usage"],
        }
        if req.proxy_url:
            launch_kwargs["proxy"] = req.proxy_url

        bsess = sdk.launch(profile, **launch_kwargs)
        if not getattr(bsess, "cdp_url", None):
            raise RuntimeError("CDP endpoint unavailable — shardx failed to expose remote-debugging port")

        with sync_playwright() as pw:
            browser = pw.chromium.connect_over_cdp(bsess.cdp_url)
            try:
                context = browser.contexts[0] if browser.contexts else browser.new_context()
                page = context.new_page()
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    raise TimeoutError(f"shardbrowser exceeded timeout_ms={req.timeout_ms}")
                attempt_req = ScrapeRequest(
                    url=req.url,
                    proxy_url=req.proxy_url,
                    timeout_ms=rem_ms,
                    capture_screenshot=req.capture_screenshot,
                )
                return navigate_and_capture_playwright_sync(page, attempt_req, deadline=deadline)
            finally:
                try:
                    browser.close()
                except Exception:
                    pass
    finally:
        if bsess is not None:
            try:
                bsess.stop()
            except Exception:
                pass
        if owns_profiles_dir:
            shutil.rmtree(attempt_profiles_dir, ignore_errors=True)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    attempt_profiles_dir = tempfile.mkdtemp(prefix="shardx-attempt-")
    try:
        return run_scrape_in_subprocess(
            os.path.abspath(__file__),
            req,
            adapter_slug="shardbrowser",
            grace_sec=8.0,
            extra_env={"SHARDX_ATTEMPT_PROFILES_DIR": attempt_profiles_dir},
        )
    finally:
        shutil.rmtree(attempt_profiles_dir, ignore_errors=True)


if __name__ == "__main__":
    if "--worker" in sys.argv:
        raise SystemExit(run_worker_cli(_scrape_in_worker))
    serve_adapter("shardbrowser", scrape, supports_screenshots=True, tool_version=resolve_package_version("shardx"))
