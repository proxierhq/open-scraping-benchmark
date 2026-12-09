"""Unit tests for the Crawlee (Python) PlaywrightCrawler adapter."""

from __future__ import annotations

import importlib.util
import os
import sys
import types
import unittest
from typing import Any

from _shared.py_runtime import ScrapeRequest


def _load_crawlee_python_module(fake_state: dict[str, Any]) -> types.ModuleType:
    """Load adapters/crawlee-python/app.py with a realistic Crawlee stub.

    The stub reproduces Crawlee's global default RequestQueue deduplication when
    `request_manager` is omitted and `crawler.run([url])` is used, ensuring
    regressions back to the global queue fail on back-to-back repeat URLs.
    """
    global_seen_urls: set[str] = set()
    fake_state["crawlers"] = []
    fake_state["request_lists"] = []
    fake_state["statistics_calls"] = []
    fake_state["global_queue_urls"] = global_seen_urls

    class FakeConfiguration:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    class FakeMemoryStorageClient:
        pass

    class FakeLocalEventManager:
        def __init__(self, config: Any) -> None:
            self.config = config

        @classmethod
        def from_config(cls, config: Any) -> "FakeLocalEventManager":
            return cls(config)

    class FakeProxyConfiguration:
        def __init__(self, proxy_urls: list[str]) -> None:
            self.proxy_urls = proxy_urls

    class FakeCrawleeRequest:
        def __init__(self, url: str) -> None:
            self.url = url

        @classmethod
        def from_url(cls, url: str) -> "FakeCrawleeRequest":
            if ":bad" in url:
                raise ValueError(f"invalid URL: {url}")
            return cls(url)

    class FakeRequestList:
        def __init__(self, requests: list[Any]) -> None:
            self.requests = list(requests)
            fake_state["request_lists"].append(self)

    class FakeStatistics:
        def __init__(self, kwargs: dict[str, Any]) -> None:
            self.kwargs = kwargs

        @classmethod
        def with_default_state(cls, **kwargs: Any) -> "FakeStatistics":
            fake_state["statistics_calls"].append(kwargs)
            return cls(kwargs)

    class FakeFrame:
        pass

    class FakeRequest:
        def is_navigation_request(self) -> bool:
            return True

    class FakeResponse:
        def __init__(self, status: int, url: str, frame: FakeFrame, headers: dict[str, str]) -> None:
            self.status = status
            self.url = url
            self.frame = frame
            self.headers = headers
            self.request = FakeRequest()

    class FakePage:
        def __init__(self, url: str, status: int, title: str, html: str) -> None:
            self.main_frame = FakeFrame()
            self.url = url
            self._status = status
            self._title = title
            self._html = html
            self._listeners: list[Any] = []

        def on(self, event: str, fn: Any) -> None:
            if event == "response":
                self._listeners.append(fn)

        def emit_response(self, resp: FakeResponse) -> None:
            for fn in self._listeners:
                fn(resp)

        async def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:
            return None

        async def content(self) -> str:
            return self._html

        async def title(self) -> str:
            return self._title

    class FakeRouter:
        def __init__(self) -> None:
            self.handler: Any = None

        def default_handler(self, fn: Any) -> Any:
            self.handler = fn
            return fn

    class FakePlaywrightCrawler:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.router = FakeRouter()
            self.pre_nav_hooks: list[Any] = []
            self.error_handlers: list[Any] = []
            self.failed_handlers: list[Any] = []
            self.run_calls: list[dict[str, Any]] = []
            fake_state["crawlers"].append(self)

        def pre_navigation_hook(self, fn: Any) -> Any:
            self.pre_nav_hooks.append(fn)
            return fn

        def error_handler(self, fn: Any) -> Any:
            self.error_handlers.append(fn)
            return fn

        def failed_request_handler(self, fn: Any) -> Any:
            self.failed_handlers.append(fn)
            return fn

        async def run(self, requests: list[str] | None = None, *, purge_request_queue: bool = True) -> None:
            self.run_calls.append({"requests": requests, "purge_request_queue": purge_request_queue})
            req_manager = self.kwargs.get("request_manager")
            if req_manager is not None:
                if requests is not None:
                    raise AssertionError("do not pass requests to run() when using ephemeral RequestList")
                urls_to_crawl = list(req_manager.requests)
            else:
                # Reproduce Crawlee's globally cached default RequestQueue dedup trap.
                urls_to_crawl = []
                for u in requests or []:
                    if u not in global_seen_urls:
                        global_seen_urls.add(u)
                        urls_to_crawl.append(u)

            for item in urls_to_crawl:
                url = item.url if hasattr(item, "url") else str(item)
                status = int(fake_state.get("next_status", 200))
                title = str(fake_state.get("next_title", "Repeat Page"))
                html = str(
                    fake_state.get(
                        "next_html",
                        "<html><head><title>Repeat Page</title></head><body><h1>Catalog</h1>"
                        + ("item " * 60)
                        + "</body></html>",
                    )
                )
                page = FakePage(url, status, title, html)
                pre_ctx = types.SimpleNamespace(page=page)
                for hook in self.pre_nav_hooks:
                    await hook(pre_ctx)
                resp = FakeResponse(status, url, page.main_frame, {"content-type": "text/html; charset=utf-8"})
                page.emit_response(resp)
                ctx = types.SimpleNamespace(page=page, response=resp)
                assert self.router.handler is not None
                await self.router.handler(ctx)

    crawlee_pkg = types.ModuleType("crawlee")
    crawlee_pkg.Request = FakeCrawleeRequest  # type: ignore[attr-defined]
    cfg_mod = types.ModuleType("crawlee.configuration")
    cfg_mod.Configuration = FakeConfiguration  # type: ignore[attr-defined]
    crawlers_mod = types.ModuleType("crawlee.crawlers")
    crawlers_mod.PlaywrightCrawler = FakePlaywrightCrawler  # type: ignore[attr-defined]
    crawlers_mod.PlaywrightCrawlingContext = Any  # type: ignore[attr-defined]
    crawlers_mod.PlaywrightPreNavCrawlingContext = Any  # type: ignore[attr-defined]
    events_mod = types.ModuleType("crawlee.events")
    events_mod.LocalEventManager = FakeLocalEventManager  # type: ignore[attr-defined]
    proxy_mod = types.ModuleType("crawlee.proxy_configuration")
    proxy_mod.ProxyConfiguration = FakeProxyConfiguration  # type: ignore[attr-defined]
    loaders_mod = types.ModuleType("crawlee.request_loaders")
    loaders_mod.RequestList = FakeRequestList  # type: ignore[attr-defined]
    stats_mod = types.ModuleType("crawlee.statistics")
    stats_mod.Statistics = FakeStatistics  # type: ignore[attr-defined]
    storage_mod = types.ModuleType("crawlee.storage_clients")
    storage_mod.MemoryStorageClient = FakeMemoryStorageClient  # type: ignore[attr-defined]

    stubbed = {
        "crawlee": crawlee_pkg,
        "crawlee.configuration": cfg_mod,
        "crawlee.crawlers": crawlers_mod,
        "crawlee.events": events_mod,
        "crawlee.proxy_configuration": proxy_mod,
        "crawlee.request_loaders": loaders_mod,
        "crawlee.statistics": stats_mod,
        "crawlee.storage_clients": storage_mod,
    }
    previous = {name: sys.modules.get(name) for name in stubbed}
    sys.modules.update(stubbed)
    try:
        app_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")
        spec = importlib.util.spec_from_file_location("_test_crawlee_python_app", app_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for name, prev in previous.items():
            if prev is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = prev


class CrawleePythonAdapterTests(unittest.TestCase):
    def test_back_to_back_repeat_url_scrapes_use_ephemeral_request_list_without_dedup(self) -> None:
        state: dict[str, Any] = {}
        mod = _load_crawlee_python_module(state)

        target_url = "https://example.com/products/widget-123"
        req = ScrapeRequest(url=target_url, timeout_ms=10000, capture_screenshot=False)

        first = mod.scrape(req)
        second = mod.scrape(req)

        self.assertEqual(first.http_status, 200)
        self.assertEqual(first.title, "Repeat Page")
        self.assertIn("Catalog", first.html)

        self.assertEqual(second.http_status, 200)
        self.assertEqual(second.title, "Repeat Page")
        self.assertIn("Catalog", second.html)

        # Each scrape must create a fresh ephemeral RequestList with validated Request objects.
        self.assertEqual(len(state["request_lists"]), 2)
        self.assertIsNot(state["request_lists"][0], state["request_lists"][1])
        self.assertEqual([r.url for r in state["request_lists"][0].requests], [target_url])
        self.assertEqual([r.url for r in state["request_lists"][1].requests], [target_url])
        self.assertEqual(len(state["global_queue_urls"]), 0)

        for crawler in state["crawlers"]:
            self.assertEqual(crawler.run_calls, [{"requests": None, "purge_request_queue": False}])
            self.assertFalse(crawler.kwargs["configuration"].kwargs["purge_on_start"])
            self.assertIsNotNone(crawler.kwargs["event_manager"])
            self.assertIsNotNone(crawler.kwargs["request_manager"])

        self.assertEqual(len(state["statistics_calls"]), 2)
        for stats_call in state["statistics_calls"]:
            self.assertFalse(stats_call["persistence_enabled"])
            self.assertFalse(stats_call["save_error_snapshots"])

    def test_back_to_back_repeat_blocked_url_captures_403_each_time(self) -> None:
        state: dict[str, Any] = {
            "next_status": 403,
            "next_title": "Access Denied",
            "next_html": "<html><head><title>Access Denied</title></head><body>Blocked</body></html>",
        }
        mod = _load_crawlee_python_module(state)

        req = ScrapeRequest(url="https://example.com/protected/item", timeout_ms=10000)
        first = mod.scrape(req)
        second = mod.scrape(req)

        self.assertEqual(first.http_status, 403)
        self.assertEqual(first.title, "Access Denied")
        self.assertEqual(second.http_status, 403)
        self.assertEqual(second.title, "Access Denied")
        self.assertEqual(len(state["global_queue_urls"]), 0)

    def test_malformed_url_raises_request_validation_error(self) -> None:
        state: dict[str, Any] = {}
        mod = _load_crawlee_python_module(state)

        with self.assertRaisesRegex(ValueError, "invalid URL"):
            mod.scrape(ScrapeRequest(url="http://localhost:bad/", timeout_ms=10000))
        self.assertEqual(len(state["request_lists"]), 0)


if __name__ == "__main__":
    unittest.main()
