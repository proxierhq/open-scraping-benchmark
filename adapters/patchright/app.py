"""Patchright stealth Chromium adapter (real Google Chrome, persistent context, headed via Xvfb)."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from typing import Any

from patchright.sync_api import sync_playwright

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


def _scrape_in_worker(req: ScrapeRequest) -> ScrapeResult:
    deadline = time.monotonic() + max(0.05, req.timeout_ms / 1000.0)
    proxy_cfg = parse_proxy_url(req.proxy_url)
    inherited_profile_dir = os.environ.get("PATCHRIGHT_PROFILE_DIR", "").strip()
    owns_profile_dir = not inherited_profile_dir
    profile_dir = (
        inherited_profile_dir
        if inherited_profile_dir
        else tempfile.mkdtemp(prefix="patchright-profile-")
    )
    launch_kwargs: dict[str, Any] = {
        "user_data_dir": profile_dir,
        "channel": "chrome",
        "headless": False,
        "no_viewport": True,
        "ignore_https_errors": True,
        "args": [
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--window-size=1280,720",
        ],
    }
    if proxy_cfg:
        launch_kwargs["proxy"] = proxy_cfg

    try:
        with sync_playwright() as pw:
            context = pw.chromium.launch_persistent_context(**launch_kwargs)
            try:
                page = context.pages[0] if context.pages else context.new_page()
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    raise TimeoutError(f"patchright exceeded timeout_ms={req.timeout_ms}")
                attempt_req = ScrapeRequest(
                    url=req.url,
                    proxy_url=req.proxy_url,
                    timeout_ms=rem_ms,
                    capture_screenshot=req.capture_screenshot,
                )
                return navigate_and_capture_playwright_sync(page, attempt_req, deadline=deadline)
            finally:
                try:
                    context.close()
                except Exception:
                    pass
    finally:
        if owns_profile_dir:
            shutil.rmtree(profile_dir, ignore_errors=True)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    profile_dir = tempfile.mkdtemp(prefix="patchright-profile-")
    try:
        return run_scrape_in_subprocess(
            os.path.abspath(__file__),
            req,
            adapter_slug="patchright",
            grace_sec=8.0,
            extra_env={"PATCHRIGHT_PROFILE_DIR": profile_dir},
        )
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)


if __name__ == "__main__":
    if "--worker" in sys.argv:
        raise SystemExit(run_worker_cli(_scrape_in_worker))
    serve_adapter("patchright", scrape, supports_screenshots=True, tool_version=resolve_package_version("patchright"))
