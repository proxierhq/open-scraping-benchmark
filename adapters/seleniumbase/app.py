"""SeleniumBase UC mode adapter (headed via Xvfb)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from seleniumbase import SB

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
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
        sb.driver.set_page_load_timeout(timeout_sec)
        sb.uc_open_with_reconnect(req.url, reconnect_time=3)

        html_text = str(sb.get_page_source() or "")
        final_url = str(sb.get_current_url() or req.url)
        title = str(sb.get_title() or "")

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            try:
                screenshot_bytes = sb.driver.get_screenshot_as_png()
            except Exception:
                screenshot_bytes = None

        http_status = 200 if html_text else 0
        return ScrapeResult(
            http_status=http_status,
            final_url=final_url,
            title=title,
            content_type="text/html; charset=utf-8" if html_text else "",
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset={"content-type": "text/html; charset=utf-8"} if html_text else {},
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )


if __name__ == "__main__":
    serve_adapter("seleniumbase", scrape, supports_screenshots=True)
