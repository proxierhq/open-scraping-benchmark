"""SeleniumBase UC mode adapter (headed via Xvfb)."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

from seleniumbase import SB

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    serve_adapter,
)


def _format_sb_proxy(proxy_url: str) -> str | None:
    cleaned = (proxy_url or "").strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if not parsed.hostname:
        return None
    host_port = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
    if parsed.username is not None:
        creds = f"{parsed.username}:{parsed.password or ''}"
        return f"{creds}@{host_port}"
    return host_port


def _extract_top_level_status_from_perf_logs(driver: Any) -> tuple[int, dict[str, Any]]:
    """Best-effort extraction of top-level Document status/headers from CDP performance logs."""
    try:
        entries = driver.get_log("performance")
    except Exception:
        return 0, {}
    main_frame_id = ""
    status = 0
    headers: dict[str, Any] = {}
    for entry in entries or []:
        try:
            msg = json.loads(entry.get("message", "")).get("message", {})
        except Exception:
            continue
        if msg.get("method") != "Network.responseReceived":
            continue
        params = msg.get("params") or {}
        if params.get("type") != "Document":
            continue
        frame_id = str(params.get("frameId") or "")
        if not main_frame_id and frame_id:
            main_frame_id = frame_id
        if main_frame_id and frame_id and frame_id != main_frame_id:
            continue
        resp = params.get("response") or {}
        code = int(resp.get("status") or 0)
        if code > 0:
            status = code
            headers = resp.get("headers") or {}
    return status, headers


def scrape(req: ScrapeRequest) -> ScrapeResult:
    sb_kwargs: dict[str, Any] = {
        "uc": True,
        "headed": True,
        "headless": False,
        "page_load_strategy": "normal",
    }
    sb_proxy = _format_sb_proxy(req.proxy_url)
    if sb_proxy:
        sb_kwargs["proxy"] = sb_proxy

    timeout_sec = max(5, int(req.timeout_ms / 1000))
    with SB(**sb_kwargs) as sb:
        sb.set_window_size(1280, 720)
        # Enforce exact 1280x720 inner page viewport via CDP (not just outer window chrome).
        try:
            sb.driver.execute_cdp_cmd(
                "Emulation.setDeviceMetricsOverride",
                {
                    "width": 1280,
                    "height": 720,
                    "deviceScaleFactor": 1,
                    "mobile": False,
                },
            )
        except Exception:
            pass

        sb.driver.set_page_load_timeout(timeout_sec)
        sb.uc_open_with_reconnect(req.url, reconnect_time=3)

        html_text = str(sb.get_page_source() or "")
        final_url = str(sb.get_current_url() or req.url)
        title = str(sb.get_title() or "")

        # Re-assert inner viewport before screenshot in case UC reconnect reset metrics.
        try:
            sb.driver.execute_cdp_cmd(
                "Emulation.setDeviceMetricsOverride",
                {
                    "width": 1280,
                    "height": 720,
                    "deviceScaleFactor": 1,
                    "mobile": False,
                },
            )
        except Exception:
            pass

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            try:
                screenshot_bytes = sb.driver.get_screenshot_as_png()
            except Exception:
                screenshot_bytes = None

        # Never fabricate HTTP 200 from non-empty HTML; report 0 if real status is unavailable.
        http_status, raw_headers = _extract_top_level_status_from_perf_logs(sb.driver)
        headers_subset = filter_headers_subset(raw_headers, req.proxy_url)
        content_type = headers_subset.get("content-type", "")
        if not content_type and html_text:
            content_type = "text/html; charset=utf-8"

        return ScrapeResult(
            http_status=http_status,
            final_url=final_url,
            title=title,
            content_type=content_type,
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset=headers_subset,
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )


if __name__ == "__main__":
    serve_adapter("seleniumbase", scrape, supports_screenshots=True)
