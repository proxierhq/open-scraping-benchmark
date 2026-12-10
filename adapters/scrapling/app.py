"""Scrapling StealthyFetcher browser adapter (headed via Xvfb, Cloudflare solver, WebRTC guard)."""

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
    extract_html_metadata_with_count,
    filter_headers_subset,
    is_timeout_error,
    navigate_and_capture_playwright_sync,
    read_rendered_snapshot_sync,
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
    dcl_snapshot: dict[str, Any] = {
        "html": "",
        "inner_text": "",
        "has_inner_text": False,
        "title": "",
        "url": "",
        "status": 0,
        "headers": {},
    }

    def page_setup(page: Any) -> None:
        tracker_holder["tracker"] = attach_main_frame_response_tracker(page)

        def _on_domcontentloaded(*_args: Any) -> None:
            # Snapshot response metadata BEFORE reading DOM/title/innerText and verify
            # nav_seq did not advance mid-read so HTML, visible text, and status/headers
            # always match the exact same navigation.
            try:
                # Sync Playwright page.evaluate() ignores set_default_timeout; skip
                # initiating a DCL snapshot if remaining budget is below a safe floor.
                if (deadline - time.monotonic()) <= 0.15:
                    return
                tracker = tracker_holder.get("tracker") or {}
                nav_seq_before = int(tracker.get("nav_seq") or 0)
                snap_status = int(tracker.get("status") or 0)
                raw_headers = tracker.get("headers")
                snap_headers = dict(raw_headers) if isinstance(raw_headers, dict) else {}
                snap_tracker_url = str(tracker.get("url") or "")

                snap = read_rendered_snapshot_sync(
                    page,
                    deadline=deadline,
                    retries=1,
                    allow_content_fallback=True,
                )
                html = str(snap.get("html") or "")
                if not html:
                    return
                title = str(snap.get("title") or "")
                cur_url = str(snap.get("url") or "")
                if int(tracker.get("nav_seq") or 0) != nav_seq_before:
                    return
                resolved_url = cur_url if cur_url and cur_url != "about:blank" else snap_tracker_url
                if not resolved_url or resolved_url == "about:blank":
                    return
                dcl_snapshot["html"] = html
                dcl_snapshot["inner_text"] = str(snap.get("inner_text") or "")
                dcl_snapshot["inner_text_len"] = int(snap.get("inner_text_len") or len(dcl_snapshot["inner_text"]))
                dcl_snapshot["has_inner_text"] = bool(snap.get("has_inner_text", False))
                dcl_snapshot["title"] = title
                dcl_snapshot["url"] = resolved_url
                dcl_snapshot["status"] = snap_status
                dcl_snapshot["headers"] = snap_headers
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
        if (deadline - time.monotonic()) <= 0.05:
            return page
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
        "headless": False,
        "solve_cloudflare": True,
        "google_search": True,
        "block_webrtc": True,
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
        rescued_html = str(dcl_snapshot["html"] or "")
        rescued_url = str(dcl_snapshot["url"] or "")
        rescued_status = int(dcl_snapshot["status"] or 0)
        if len(rescued_html) >= 200 and rescued_url not in ("", "about:blank"):
            headers_subset = filter_headers_subset(dcl_snapshot["headers"], req.proxy_url)
            content_type = headers_subset.get("content-type", "")
            if not content_type:
                content_type = "text/html; charset=utf-8"
            rescued_has_inner = bool(dcl_snapshot["has_inner_text"])
            if rescued_has_inner:
                rescued_visible = str(dcl_snapshot["inner_text"] or "")
                rescued_chars = int(dcl_snapshot.get("inner_text_len") or len(rescued_visible))
            else:
                _, rescued_visible, rescued_chars = extract_html_metadata_with_count(rescued_html)
            return ScrapeResult(
                http_status=rescued_status,
                final_url=rescued_url,
                title=str(dcl_snapshot["title"] or ""),
                content_type=content_type,
                body_bytes=len(rescued_html.encode("utf-8", errors="replace")),
                visible_text_sample=rescued_visible,
                visible_text_chars=rescued_chars,
                visible_text_is_rendered=rescued_has_inner,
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
