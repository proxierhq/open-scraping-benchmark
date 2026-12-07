"""curl_cffi HTTP adapter (default Chrome TLS impersonation)."""

from __future__ import annotations

from curl_cffi import requests as curl_requests

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    resolve_package_version,
    serve_adapter,
)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(1.0, req.timeout_ms / 1000.0)
    proxies = {"http": req.proxy_url, "https": req.proxy_url} if req.proxy_url else None

    with curl_requests.Session(impersonate="chrome") as session:
        resp = session.get(
            req.url,
            proxies=proxies,
            timeout=timeout_sec,
            allow_redirects=True,
        )
        raw_bytes = resp.content or b""
        html_text = resp.text if isinstance(resp.text, str) else raw_bytes.decode("utf-8", errors="replace")
        headers_subset = filter_headers_subset(resp.headers, req.proxy_url)

        return ScrapeResult(
            http_status=int(resp.status_code),
            final_url=str(resp.url or req.url),
            content_type=headers_subset.get("content-type", ""),
            body_bytes=len(raw_bytes),
            headers_subset=headers_subset,
            html=html_text,
        )


if __name__ == "__main__":
    serve_adapter("curl-cffi", scrape, supports_screenshots=False, tool_version=resolve_package_version("curl-cffi"))
