"""Scrapling StealthyFetcher browser adapter."""

from __future__ import annotations

import os
import sys
import time
from typing import Any

from scrapling.fetchers import StealthySession

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    attach_main_frame_response_tracker,
    filter_headers_subset,
    is_timeout_error,
    navigate_and_capture_playwright_sync,
    resolve_package_version,
    run_scrape_in_subprocess,
    run_worker_cli,
    serve_adapter,
)


def _scrape_in_worker(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(0.05, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec
    tracker_holder: dict[str, Any] = {"tracker": None}
    captured_result: dict[str, ScrapeResult | None] = {"result": None}
    dcl_snapshot: dict[str, str] = {"html": "", "title": "", "url": ""}

    def page_setup(page: Any) -> None:
        tracker_holder["tracker"] = attach_main_frame_response_tracker(page)

        def _on_domcontentloaded(*_args: Any) -> None:
            # Snapshot DOM on domcontentloaded so if a slow third-party asset blocks
            # window.onload and causes Scrapling's fetch() to raise TimeoutError
            # before page_action runs, we can still rescue the loaded HTTP 200 DOM.
            try:
                if time.monotonic() >= deadline:
                    return
                dcl_snapshot["html"] = str(page.content() or "")
                try:
                    dcl_snapshot["title"] = str(page.title() or "")
                except Exception:
                    pass
                try:
                    dcl_snapshot["url"] = str(page.url or "")
                except Exception:
                    pass
            except Exception:
                pass

        if hasattr(page, "on"):
            page.on("domcontentloaded", _on_domcontentloaded)

        rem_setup_ms = int((deadline - time.monotonic()) * 1000)
        if rem_setup_ms > 0:
            if hasattr(page, "set_default_navigation_timeout"):
                try:
                    page.set_default_navigation_timeout(rem_setup_ms)
                except Exception:
                    pass
            if hasattr(page, "set_default_timeout"):
                try:
                    page.set_default_timeout(rem_setup_ms)
                except Exception:
                    pass

    def page_action(page: Any) -> Any:
        try:
            captured_result["result"] = navigate_and_capture_playwright_sync(
                page,
                req,
                skip_goto=True,
                tracker=tracker_holder["tracker"],
                deadline=deadline,
            )
        except Exception:
            captured_result["result"] = None
        return page

    # Avoid hard network_idle=True (which hangs indefinitely on sites with continuous
    # beacons/analytics and leaks Chromium processes). Disable Scrapling's built-in
    # multi-attempt retries (retries=1) and compute fetch timeout AFTER browser startup
    # so navigation never consumes teardown grace past the caller's deadline.
    session_kwargs: dict[str, Any] = {
        "headless": True,
        "network_idle": False,
        "retries": 1,
        "extra_flags": ["--no-sandbox", "--disable-dev-shm-usage"],
        "page_setup": page_setup,
        "page_action": page_action,
    }
    if req.proxy_url:
        session_kwargs["proxy"] = req.proxy_url

    response = None
    try:
        with StealthySession(**session_kwargs) as session:
            rem_ms = int((deadline - time.monotonic()) * 1000)
            if rem_ms <= 0:
                raise TimeoutError(f"scrapling exceeded timeout_ms={req.timeout_ms}")
            response = session.fetch(req.url, timeout=rem_ms)
    except Exception as exc:
        if not is_timeout_error(exc):
            raise
        tracker = tracker_holder.get("tracker") or {}
        rescued_status = int(tracker.get("status") or 0)
        rescued_html = dcl_snapshot["html"]
        rescued_url = dcl_snapshot["url"] or str(tracker.get("url") or req.url)
        if rescued_status > 0 or (len(rescued_html) >= 200 and rescued_url not in ("", "about:blank")):
            headers_subset = filter_headers_subset(tracker.get("headers") or {}, req.proxy_url)
            content_type = headers_subset.get("content-type", "")
            if not content_type and rescued_html:
                content_type = "text/html; charset=utf-8"
            return ScrapeResult(
                http_status=rescued_status,
                final_url=rescued_url,
                title=dcl_snapshot["title"],
                content_type=content_type,
                body_bytes=len(rescued_html.encode("utf-8", errors="replace")),
                headers_subset=headers_subset,
                html=rescued_html,
                screenshot_bytes=None,
            )
        raise

    # Prefer the settled final-response capture from page_action when available.
    if captured_result["result"] is not None:
        res = captured_result["result"]
        if res.http_status <= 0:
            fallback_status = int(getattr(response, "status", 0) or 0)
            if fallback_status > 0:
                res.http_status = fallback_status
        if not res.headers_subset:
            res.headers_subset = filter_headers_subset(getattr(response, "headers", None), req.proxy_url)
            if not res.content_type:
                res.content_type = res.headers_subset.get("content-type", "")
        return res

    if time.monotonic() >= deadline:
        raise TimeoutError(f"scrapling exceeded timeout_ms={req.timeout_ms}")

    raw_body = getattr(response, "body", b"") or b""
    if isinstance(raw_body, str):
        html_text = raw_body
        body_bytes = len(raw_body.encode("utf-8", errors="replace"))
    else:
        body_bytes = len(raw_body)
        html_text = getattr(response, "html_content", "") or raw_body.decode("utf-8", errors="replace")

    headers_subset = filter_headers_subset(getattr(response, "headers", None), req.proxy_url)

    return ScrapeResult(
        http_status=int(getattr(response, "status", 0) or 0),
        final_url=str(getattr(response, "url", "") or req.url),
        content_type=headers_subset.get("content-type", ""),
        body_bytes=body_bytes,
        headers_subset=headers_subset,
        html=html_text,
        screenshot_bytes=None,
    )


def scrape(req: ScrapeRequest) -> ScrapeResult:
    # Run each StealthyFetcher scrape in an isolated session process group so a
    # hung browser/driver close cannot deadlock the container's concurrency-1 lock.
    return run_scrape_in_subprocess(
        os.path.abspath(__file__),
        req,
        adapter_slug="scrapling",
        grace_sec=8.0,
    )


if __name__ == "__main__":
    if "--worker" in sys.argv:
        raise SystemExit(run_worker_cli(_scrape_in_worker))
    serve_adapter("scrapling", scrape, supports_screenshots=True, tool_version=resolve_package_version("scrapling"))
