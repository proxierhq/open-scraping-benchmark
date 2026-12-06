"""Scrapy HTTP adapter (default HTTP spider via persistent Twisted reactor)."""

from __future__ import annotations

import threading
from typing import Any

import scrapy
from scrapy.crawler import CrawlerRunner
from scrapy.settings import Settings
from twisted.internet import reactor

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    classify_error_kind,
    filter_headers_subset,
    scrub_proxy_credentials,
    serve_adapter,
)

_REACTOR_LOCK = threading.Lock()
_REACTOR_STARTED = False


def _ensure_reactor() -> None:
    global _REACTOR_STARTED
    with _REACTOR_LOCK:
        if _REACTOR_STARTED:
            return
        thread = threading.Thread(
            target=reactor.run,
            kwargs={"installSignalHandlers": False},
            name="scrapy-twisted-reactor",
            daemon=True,
        )
        thread.start()
        _REACTOR_STARTED = True


def scrape(req: ScrapeRequest) -> ScrapeResult:
    _ensure_reactor()
    timeout_sec = max(1.0, req.timeout_ms / 1000.0)
    done = threading.Event()
    outcome: dict[str, Any] = {}

    class SingleURLSpider(scrapy.Spider):
        name = "proxier_single_url"

        async def start(self):  # type: ignore[override]
            meta: dict[str, Any] = {"download_timeout": timeout_sec}
            if req.proxy_url:
                meta["proxy"] = req.proxy_url
            yield scrapy.Request(
                url=req.url,
                callback=self.parse_page,
                errback=self.parse_error,
                dont_filter=True,
                meta=meta,
            )

        def parse_page(self, response: scrapy.http.Response) -> None:
            raw_body = response.body or b""
            try:
                html_text = response.text
            except Exception:
                html_text = raw_body.decode("utf-8", errors="replace")
            raw_headers = {
                k.decode("latin-1", errors="replace"): [
                    v.decode("latin-1", errors="replace") for v in vals
                ]
                for k, vals in response.headers.items()
            }
            headers_subset = filter_headers_subset(raw_headers, req.proxy_url)
            outcome["result"] = ScrapeResult(
                http_status=int(response.status),
                final_url=str(response.url or req.url),
                content_type=headers_subset.get("content-type", ""),
                body_bytes=len(raw_body),
                headers_subset=headers_subset,
                html=html_text,
            )

        def parse_error(self, failure: Any) -> None:
            exc = failure.value if hasattr(failure, "value") else RuntimeError(str(failure))
            outcome["error"] = exc

    settings = Settings(
        {
            "LOG_ENABLED": False,
            "TELNETCONSOLE_ENABLED": False,
            "ROBOTSTXT_OBEY": False,
            "HTTPERROR_ALLOW_ALL": True,
            "RETRY_ENABLED": False,
            "DOWNLOAD_TIMEOUT": timeout_sec,
            "CONCURRENT_REQUESTS": 1,
        }
    )

    def _run_crawl() -> None:
        runner = CrawlerRunner(settings)
        deferred = runner.crawl(SingleURLSpider)
        deferred.addBoth(lambda _res: done.set())

    reactor.callFromThread(_run_crawl)
    finished = done.wait(timeout=timeout_sec + 5.0)
    if not finished:
        return ScrapeResult(
            http_status=0,
            final_url=req.url,
            error_kind="timeout",
            error_message=f"scrapy request exceeded timeout_ms={req.timeout_ms}",
        )

    if "result" in outcome:
        return outcome["result"]

    exc = outcome.get("error") or RuntimeError("scrapy crawl returned no response")
    return ScrapeResult(
        http_status=0,
        final_url=req.url,
        error_kind=classify_error_kind(exc),
        error_message=scrub_proxy_credentials(f"{type(exc).__name__}: {exc}", req.proxy_url),
    )


if __name__ == "__main__":
    serve_adapter("scrapy", scrape, supports_screenshots=False)
