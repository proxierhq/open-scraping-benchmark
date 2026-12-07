"""Scrapling StealthyFetcher browser adapter."""

from __future__ import annotations

from typing import Any

from scrapling.fetchers import StealthyFetcher

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    resolve_package_version,
    serve_adapter,
)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    captured_screenshot: dict[str, bytes | None] = {"png": None}

    def page_action(page: Any) -> Any:
        try:
            page.set_viewport_size({"width": 1280, "height": 720})
        except Exception:
            pass
        if req.capture_screenshot:
            try:
                captured_screenshot["png"] = page.screenshot(
                    type="png",
                    full_page=False,
                    timeout=min(5000, req.timeout_ms),
                )
            except Exception:
                captured_screenshot["png"] = None
        return page

    fetch_kwargs: dict[str, Any] = {
        "headless": True,
        "network_idle": True,
        "timeout": req.timeout_ms,
        "page_action": page_action,
    }
    if req.proxy_url:
        fetch_kwargs["proxy"] = req.proxy_url

    response = StealthyFetcher.fetch(req.url, **fetch_kwargs)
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
        screenshot_bytes=captured_screenshot["png"],
    )


if __name__ == "__main__":
    serve_adapter("scrapling", scrape, supports_screenshots=True, tool_version=resolve_package_version("scrapling"))
