"""Scrapy HTTP adapter (default HTTP spider via AsyncioSelectorReactor)."""

from __future__ import annotations

import asyncio
import threading
from typing import Any

# Install AsyncioSelectorReactor BEFORE importing twisted.internet.reactor (required by Scrapy 2.20).
from twisted.internet import asyncioreactor

try:
    asyncioreactor.install(asyncio.new_event_loop())
except Exception:
    # Reactor already installed in this interpreter.
    pass

import scrapy  # noqa: E402
from scrapy.crawler import CrawlerRunner  # noqa: E402
from scrapy.settings import Settings  # noqa: E402
from twisted.internet import reactor  # noqa: E402

from _shared.py_runtime import (  # noqa: E402
    ScrapeRequest,
    ScrapeResult,
    classify_error_kind,
    filter_headers_subset,
    scrub_proxy_credentials,
    resolve_package_version,
    serve_adapter,
)

_REACTOR_LOCK = threading.Lock()
_REACTOR_STARTED = False
_ACTIVE_CRAWL_DONE: threading.Event | None = None


def _ensure_reactor() -> None:
    global _REACTOR_STARTED
    with _REACTOR_LOCK:
        if _REACTOR_STARTED:
            return
        thread = threading.Thread(
            target=reactor.run,
            kwargs={"installSignalHandlers": False},
            name="scrapy-asyncio-reactor",
            daemon=True,
        )
        thread.start()
        _REACTOR_STARTED = True


def scrape(req: ScrapeRequest) -> ScrapeResult:
    global _ACTIVE_CRAWL_DONE
    _ensure_reactor()

    # Never admit a new crawl if a prior timed-out crawl is still shutting down.
    prior = _ACTIVE_CRAWL_DONE
    if prior is not None and not prior.is_set():
        if not prior.wait(timeout=5.0):
            return ScrapeResult(
                http_status=0,
                final_url=req.url,
                error_kind="adapter_busy",
                error_message="previous scrapy crawl is still shutting down",
            )

    timeout_sec = max(1.0, req.timeout_ms / 1000.0)
    done = threading.Event()
    _ACTIVE_CRAWL_DONE = done
    outcome: dict[str, Any] = {}
    state: dict[str, Any] = {}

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
            "TWISTED_REACTOR": "twisted.internet.asyncioreactor.AsyncioSelectorReactor",
            "LOG_ENABLED": False,
            "TELNETCONSOLE_ENABLED": False,
            "ROBOTSTXT_OBEY": False,
            "HTTPERROR_ALLOW_ALL": True,
            "RETRY_ENABLED": False,
            "DOWNLOAD_TIMEOUT": timeout_sec,
            "CONCURRENT_REQUESTS": 1,
            "USER_AGENT": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/136.0.0.0 Safari/537.36"
            ),
            "DEFAULT_REQUEST_HEADERS": {
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Upgrade-Insecure-Requests": "1",
            },
        }
    )

    def _run_crawl() -> None:
        runner = CrawlerRunner(settings)
        crawler = runner.create_crawler(SingleURLSpider)
        state["crawler"] = crawler
        deferred = runner.crawl(crawler)
        state["deferred"] = deferred
        deferred.addBoth(lambda _res: done.set())

    reactor.callFromThread(_run_crawl)
    finished = done.wait(timeout=timeout_sec + 5.0)
    if not finished:
        cleanup_done = threading.Event()

        def _cancel_crawl() -> None:
            crawler = state.get("crawler")
            deferred = state.get("deferred")
            try:
                if crawler is not None:
                    stop_d = crawler.stop()
                    if stop_d is not None and hasattr(stop_d, "addBoth"):
                        stop_d.addBoth(lambda _res: cleanup_done.set())
                    else:
                        cleanup_done.set()
                else:
                    cleanup_done.set()
            except Exception:
                cleanup_done.set()
            try:
                if deferred is not None and not deferred.called:
                    deferred.cancel()
            except Exception:
                pass

        reactor.callFromThread(_cancel_crawl)
        stopped = cleanup_done.wait(timeout=10.0)
        settled = done.wait(timeout=5.0)
        if stopped and settled:
            _ACTIVE_CRAWL_DONE = None
        return ScrapeResult(
            http_status=0,
            final_url=req.url,
            error_kind="timeout",
            error_message=f"scrapy request exceeded timeout_ms={req.timeout_ms}",
        )

    _ACTIVE_CRAWL_DONE = None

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
    serve_adapter("scrapy", scrape, supports_screenshots=False, tool_version=resolve_package_version("Scrapy"))
