"""Unit tests for adapters/_shared/py_runtime.py and adapter security invariants."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import types
import unittest
from urllib.request import Request, urlopen

# Allow running directly via `python3 -m unittest adapters/_shared/test_py_runtime.py`.
ADAPTERS_DIR = str(Path(__file__).resolve().parent.parent)
if ADAPTERS_DIR not in sys.path:
    sys.path.insert(0, ADAPTERS_DIR)

from _shared.py_runtime import (  # noqa: E402
    AdapterServer,
    ScrapeRequest,
    ScrapeResult,
    encode_screenshot_webp_b64,
    extract_html_metadata,
    filter_headers_subset,
    parse_proxy_url,
    parse_webp_dimensions,
    scrub_proxy_credentials,
)

# Valid minimal 1280x720 lossless WebP image (86 bytes).
SAMPLE_1280X720_WEBP_BYTES = base64.b64decode(
    "UklGRk4AAABXRUJQVlA4TEEAAAAv/8SzAAdQkEIUpv8BBW3bMOUPvzuO6H+G//znP//5z3/+85///Oc///nPf/7zn//85z//+c9//vOf//znP/+rAQA="
)
# Valid minimal 1x1 WebP image (wrong dimensions; must be normalized or rejected).
SAMPLE_1X1_WEBP_BYTES = base64.b64decode(
    "UklGRiQAAABXRUJQVlA4IBgAAAAwAQCdASoBAAEAAwA0JaQAA3AA/vuUAAA="
)


def _start_test_server(
    scrape_fn,
    *,
    adapter_slug: str = "test-py",
    supports_screenshots: bool = False,
    cgroup_paths: tuple[str, ...] = (),
    sample_interval_sec: float = 0.015,
) -> tuple[AdapterServer, str]:
    srv = AdapterServer(
        bind_addr=("127.0.0.1", 0),
        adapter_slug=adapter_slug,
        scrape_fn=scrape_fn,
        supports_screenshots=supports_screenshots,
        cgroup_paths=cgroup_paths,
        sample_interval_sec=sample_interval_sec,
    )
    host, port = srv.server_address[:2]
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return srv, f"http://{host}:{port}"


def _post_scrape(base_url: str, body: dict) -> tuple[int, dict]:
    raw = json.dumps(body).encode("utf-8")
    req = Request(
        f"{base_url}/scrape",
        data=raw,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _load_chrome_cdp_module() -> types.ModuleType:
    """Import adapters/chrome-cdp/app.py cleanly even when websocket-client is absent."""
    injected_stub = False
    if "websocket" not in sys.modules:
        stub = types.ModuleType("websocket")
        stub.WebSocket = object  # type: ignore[attr-defined]
        stub.WebSocketTimeoutException = TimeoutError  # type: ignore[attr-defined]
        sys.modules["websocket"] = stub
        injected_stub = True
    try:
        mod_path = Path(ADAPTERS_DIR) / "chrome-cdp" / "app.py"
        spec = importlib.util.spec_from_file_location("proxier_test_chrome_cdp", mod_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if injected_stub:
            sys.modules.pop("websocket", None)


class PyRuntimeTest(unittest.TestCase):
    def test_healthz_and_concurrency_serialization(self) -> None:
        lock = threading.Lock()
        active = 0
        max_active = 0
        entered_first = threading.Event()

        def slow_scrape(req: ScrapeRequest) -> ScrapeResult:
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            entered_first.set()
            time.sleep(0.12)
            with lock:
                active -= 1
            return ScrapeResult(
                http_status=200,
                final_url=req.url,
                html="<html><head><title>OK</title></head><body><p>Hello</p></body></html>",
            )

        srv, base_url = _start_test_server(slow_scrape, cgroup_paths=("/nonexistent/cgroup",))
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                fut1 = pool.submit(_post_scrape, base_url, {"url": "https://example.com/1", "timeout_ms": 5000})
                self.assertTrue(entered_first.wait(timeout=3.0))
                # /healthz must respond immediately even while a scrape holds the mutex.
                with urlopen(f"{base_url}/healthz", timeout=2) as health_resp:
                    self.assertEqual(health_resp.status, 200)
                    self.assertEqual(
                        json.loads(health_resp.read().decode("utf-8")),
                        {"status": "ok", "adapter": "test-py"},
                    )
                fut2 = pool.submit(_post_scrape, base_url, {"url": "https://example.com/2", "timeout_ms": 5000})
                status1, body1 = fut1.result(timeout=10)
                status2, body2 = fut2.result(timeout=10)

            self.assertEqual(status1, 200)
            self.assertEqual(status2, 200)
            self.assertEqual(max_active, 1, "expected strict concurrency = 1 serialization")
            self.assertEqual(body1["title"], "OK")
            self.assertEqual(body2["title"], "OK")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_periodic_cgroup_peak_memory_capture(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proxier-py-cgroup-") as tmpdir:
            cgroup_file = os.path.join(tmpdir, "memory.current")
            with open(cgroup_file, "w", encoding="utf-8") as fh:
                fh.write(str(50 * 1024 * 1024))

            def spiking_scrape(req: ScrapeRequest) -> ScrapeResult:
                time.sleep(0.03)
                # Spike memory mid-attempt to 200 MiB, hold across multiple sampler ticks, then drop back.
                with open(cgroup_file, "w", encoding="utf-8") as fh:
                    fh.write(str(200 * 1024 * 1024))
                time.sleep(0.08)
                with open(cgroup_file, "w", encoding="utf-8") as fh:
                    fh.write(str(60 * 1024 * 1024))
                time.sleep(0.03)
                return ScrapeResult(http_status=200, final_url=req.url, html="<html><body>Spiked</body></html>")

            srv, base_url = _start_test_server(
                spiking_scrape,
                cgroup_paths=(cgroup_file,),
                sample_interval_sec=0.015,
            )
            try:
                status, body = _post_scrape(base_url, {"url": "https://example.com/", "timeout_ms": 5000})
                self.assertEqual(status, 200)
                self.assertEqual(body["memory_scope"], "container_cgroup")
                self.assertGreaterEqual(body["peak_memory_mb"], 199.0)
                self.assertLessEqual(body["peak_memory_mb"], 201.0)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_single_scope_pinning_never_mixes_scopes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proxier-py-pin-") as tmpdir:
            cgroup_file = os.path.join(tmpdir, "memory.current")
            # Intentionally tiny reading (1 MiB) below process RSS to prove fallback is never mixed in.
            with open(cgroup_file, "w", encoding="utf-8") as fh:
                fh.write(str(1 * 1024 * 1024))

            def deleting_scrape(req: ScrapeRequest) -> ScrapeResult:
                time.sleep(0.02)
                os.unlink(cgroup_file)
                time.sleep(0.05)
                return ScrapeResult(http_status=200, final_url=req.url, html="<html><body>Pinned</body></html>")

            srv, base_url = _start_test_server(
                deleting_scrape,
                cgroup_paths=(cgroup_file,),
                sample_interval_sec=0.01,
            )
            try:
                status, body = _post_scrape(base_url, {"url": "https://example.com/"})
                self.assertEqual(status, 200)
                self.assertEqual(body["memory_scope"], "container_cgroup")
                self.assertEqual(body["peak_memory_mb"], 1.0)
            finally:
                srv.shutdown()
                srv.server_close()

        # When no cgroup file exists at start, pins to process_fallback.
        srv2, base_url2 = _start_test_server(
            lambda req: ScrapeResult(http_status=200, final_url=req.url, html="<p>Fallback</p>"),
            cgroup_paths=("/nonexistent/v2", "/nonexistent/v1"),
        )
        try:
            status, body = _post_scrape(base_url2, {"url": "https://example.com/"})
            self.assertEqual(status, 200)
            self.assertEqual(body["memory_scope"], "process_fallback")
            self.assertGreater(body["peak_memory_mb"], 0)
        finally:
            srv2.shutdown()
            srv2.server_close()

    def test_html_metadata_and_header_filtering(self) -> None:
        html = """
        <!doctype html>
        <html>
          <head>
            <title>  Example &amp; Benchmark   Title </title>
            <style>.hidden { color: red; }</style>
            <script>const secret = "do not include script";</script>
          </head>
          <body>
            <noscript>No JS fallback text</noscript>
            <h1>Hello   World</h1>
            <p>Visible &lt;content&gt; here.</p>
            <svg><text>SVG Noise</text></svg>
          </body>
        </html>
        """
        title, visible = extract_html_metadata(html)
        self.assertEqual(title, "Example & Benchmark Title")
        self.assertIn("Hello World", visible)
        self.assertIn("Visible <content> here.", visible)
        self.assertNotIn("do not include script", visible)
        self.assertNotIn("color: red", visible)
        self.assertNotIn("No JS fallback", visible)
        self.assertNotIn("SVG Noise", visible)

        long_html = "<p>" + ("a" * 6000) + "</p>"
        _, capped = extract_html_metadata(long_html)
        self.assertEqual(len(capped), 4000)

        headers = filter_headers_subset(
            {
                "Content-Type": "text/html; charset=utf-8",
                "Server": "cloudflare",
                "CF-Ray": "8ab123-HEL",
                "Set-Cookie": "session=secret",
                "Authorization": "Bearer topsecret",
                "X-DataDome": "protected",
            }
        )
        self.assertEqual(
            headers,
            {
                "content-type": "text/html; charset=utf-8",
                "server": "cloudflare",
                "cf-ray": "8ab123-HEL",
                "x-datadome": "protected",
            },
        )

    def test_proxy_credential_redaction_on_error(self) -> None:
        proxy_url = "http://user-session-98765:s3cr3tP4ss!@proxy.example.net:8000"

        def failing_scrape(req: ScrapeRequest) -> ScrapeResult:
            raise RuntimeError(
                f"proxy tunnel failed via {req.proxy_url} for user-session-98765 with s3cr3tP4ss!"
            )

        srv, base_url = _start_test_server(failing_scrape, cgroup_paths=("/nonexistent",))
        try:
            status, body = _post_scrape(
                base_url,
                {
                    "url": "https://example.com/",
                    "proxy_url": proxy_url,
                    "timeout_ms": 5000,
                },
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["http_status"], 0)
            self.assertEqual(body["error_kind"], "proxy_error")
            serialized = json.dumps(body)
            self.assertNotIn("user-session-98765", serialized)
            self.assertNotIn("s3cr3tP4ss!", serialized)
            self.assertIn("<redacted>", body["error_message"])
        finally:
            srv.shutdown()
            srv.server_close()

        parsed = parse_proxy_url(proxy_url)
        self.assertEqual(
            parsed,
            {
                "server": "http://proxy.example.net:8000",
                "username": "user-session-98765",
                "password": "s3cr3tP4ss!",
            },
        )
        self.assertNotIn("s3cr3tP4ss!", scrub_proxy_credentials("failed: s3cr3tP4ss!", proxy_url))

    def test_optional_screenshot_1280x720_and_non_poisoning(self) -> None:
        self.assertEqual(parse_webp_dimensions(SAMPLE_1280X720_WEBP_BYTES), (1280, 720))
        self.assertEqual(parse_webp_dimensions(SAMPLE_1X1_WEBP_BYTES), (1, 1))

        # 1. Browser adapter handles corrupt image without poisoning subsequent valid 1280x720 images.
        call_index = {"n": 0}

        def mixed_shot_scrape(req: ScrapeRequest) -> ScrapeResult:
            call_index["n"] += 1
            if call_index["n"] == 1:
                shot = b"not-a-valid-image"
            else:
                shot = SAMPLE_1280X720_WEBP_BYTES
            return ScrapeResult(
                http_status=200,
                final_url=req.url,
                html="<p>Browser</p>",
                screenshot_bytes=shot,
            )

        srv_browser, url_browser = _start_test_server(
            mixed_shot_scrape,
            supports_screenshots=True,
            cgroup_paths=("/nonexistent",),
        )
        try:
            # First request: corrupt image cleanly omitted without failing attempt.
            status1, body1 = _post_scrape(
                url_browser,
                {"url": "https://example.com/bad", "capture_screenshot": True},
            )
            self.assertEqual(status1, 200)
            self.assertEqual(body1["http_status"], 200)
            self.assertEqual(body1["error_kind"], "")
            self.assertNotIn("screenshot_webp_b64", body1)

            # Second request: capture_screenshot=false omits screenshot.
            _, body_off = _post_scrape(
                url_browser,
                {"url": "https://example.com/off", "capture_screenshot": False},
            )
            self.assertNotIn("screenshot_webp_b64", body_off)

            # Third request: valid 1280x720 image still succeeds cleanly.
            _, body_on = _post_scrape(
                url_browser,
                {"url": "https://example.com/ok", "capture_screenshot": True},
            )
            self.assertIn("screenshot_webp_b64", body_on)
            decoded = base64.b64decode(body_on["screenshot_webp_b64"])
            self.assertEqual(parse_webp_dimensions(decoded), (1280, 720))
        finally:
            srv_browser.shutdown()
            srv_browser.server_close()

        # 2. HTTP-only adapter omits screenshot even if capture_screenshot=true.
        srv_http, url_http = _start_test_server(
            lambda req: ScrapeResult(
                http_status=200,
                final_url=req.url,
                html="<p>HTTP</p>",
                screenshot_bytes=SAMPLE_1280X720_WEBP_BYTES,
            ),
            supports_screenshots=False,
            cgroup_paths=("/nonexistent",),
        )
        try:
            _, body_http = _post_scrape(
                url_http,
                {"url": "https://example.com/", "capture_screenshot": True},
            )
            self.assertNotIn("screenshot_webp_b64", body_http)
        finally:
            srv_http.shutdown()
            srv_http.server_close()

        # 3. When Pillow is available, non-1280x720 PNGs are normalized to exact 1280x720 WebP.
        try:
            from PIL import Image  # type: ignore
        except ImportError:
            Image = None  # type: ignore[assignment]
        if Image is not None:
            buf = io.BytesIO()
            Image.new("RGB", (1600, 900), (10, 20, 30)).save(buf, format="PNG")
            encoded_b64 = encode_screenshot_webp_b64(buf.getvalue())
            self.assertTrue(encoded_b64)
            self.assertEqual(parse_webp_dimensions(base64.b64decode(encoded_b64)), (1280, 720))

    def test_chrome_cdp_proxy_auth_scoping_and_main_frame_status(self) -> None:
        mod = _load_chrome_cdp_module()

        class FakeWS:
            def __init__(self) -> None:
                self.sent: list[dict] = []

            def send(self, raw: str) -> None:
                self.sent.append(json.loads(raw))

        ws = FakeWS()
        cdp = mod._CDPSession(
            ws,
            proxy_server="http://proxy.example.net:8000",
            proxy_auth=("proxyuser", "proxypass"),
        )
        cdp.main_frame_id = "frame-main"

        # 1. Origin HTTP 401 challenge MUST NOT receive proxy credentials.
        cdp._handle_event(
            {
                "method": "Fetch.authRequired",
                "params": {
                    "requestId": "req-origin-401",
                    "authChallenge": {
                        "source": "Server",
                        "origin": "https://victim.example.com",
                        "scheme": "Basic",
                    },
                },
            }
        )
        self.assertEqual(
            ws.sent[-1]["params"]["authChallengeResponse"],
            {"response": "Default"},
        )

        # 2. Different proxy origin MUST NOT receive proxy credentials.
        cdp._handle_event(
            {
                "method": "Fetch.authRequired",
                "params": {
                    "requestId": "req-wrong-proxy",
                    "authChallenge": {
                        "source": "Proxy",
                        "origin": "http://other-proxy.example.net:9999",
                        "scheme": "Basic",
                    },
                },
            }
        )
        self.assertEqual(
            ws.sent[-1]["params"]["authChallengeResponse"],
            {"response": "CancelAuth"},
        )

        # 2b. Scheme-less proxy origin with ambiguous/missing port MUST NOT receive credentials.
        cdp_std_port = mod._CDPSession(
            ws,
            proxy_server="http://proxy.example.net:80",
            proxy_auth=("proxyuser", "proxypass"),
        )
        cdp_std_port._handle_event(
            {
                "method": "Fetch.authRequired",
                "params": {
                    "requestId": "req-ambiguous-port",
                    "authChallenge": {
                        "source": "Proxy",
                        "origin": "proxy.example.net",
                        "scheme": "Basic",
                    },
                },
            }
        )
        self.assertEqual(
            ws.sent[-1]["params"]["authChallengeResponse"],
            {"response": "CancelAuth"},
        )

        # 3. Exact configured proxy challenge DOES receive proxy credentials.
        cdp._handle_event(
            {
                "method": "Fetch.authRequired",
                "params": {
                    "requestId": "req-right-proxy",
                    "authChallenge": {
                        "source": "Proxy",
                        "origin": "http://proxy.example.net:8000",
                        "scheme": "Basic",
                    },
                },
            }
        )
        self.assertEqual(
            ws.sent[-1]["params"]["authChallengeResponse"],
            {
                "response": "ProvideCredentials",
                "username": "proxyuser",
                "password": "proxypass",
            },
        )

        # 4. Top-level Document status 403 is recorded and NOT overwritten by iframe Document 200.
        cdp._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "frame-main",
                    "response": {"status": 403, "headers": {"server": "cloudflare"}},
                },
            }
        )
        cdp._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "frame-iframe-1",
                    "response": {"status": 200, "headers": {"server": "iframe-srv"}},
                },
            }
        )
        self.assertEqual(cdp.main_status, 403)
        self.assertEqual(cdp.main_headers, {"server": "cloudflare"})

    def test_healthz_reports_normalized_tool_version(self) -> None:
        from _shared.py_runtime import normalize_tool_version, resolve_command_version

        self.assertEqual(normalize_tool_version("v0.6.5\n"), "0.6.5")
        self.assertEqual(normalize_tool_version("V1.65.2"), "1.65.2")
        self.assertEqual(resolve_command_version(["python3", "--version"]).count(".") >= 1, True)

        def ok_scrape(req: ScrapeRequest) -> ScrapeResult:
            return ScrapeResult(http_status=200, final_url=req.url, html="<p>ok</p>")

        srv = AdapterServer(
            ("127.0.0.1", 0),
            adapter_slug="version-test",
            scrape_fn=ok_scrape,
            cgroup_paths=("/nonexistent/cgroup",),
            tool_version="v1.2.3",
        )
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        t.start()
        try:
            port = srv.server_address[1]
            with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body, {"status": "ok", "adapter": "version-test", "tool_version": "1.2.3"})
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_navigation_final_response_challenge_settle_and_content_retry(self) -> None:
        from _shared.py_runtime import (
            filter_headers_subset,
            looks_like_challenge,
            navigate_and_capture_playwright_sync,
        )

        # Expanded WAF header allowlist preserves PX, Imperva, AWS WAF, and x-kpsdk-* headers.
        filtered = filter_headers_subset(
            {
                "Content-Type": "text/html",
                "X-PX-Blocked": "1",
                "X-Iinfo": "10-1234",
                "X-Amzn-Errortype": "WAF",
                "X-Kpsdk-Cd": "abc",
                "Set-Cookie": "secret=1",
            }
        )
        self.assertEqual(filtered["x-px-blocked"], "1")
        self.assertEqual(filtered["x-iinfo"], "10-1234")
        self.assertEqual(filtered["x-amzn-errortype"], "WAF")
        self.assertEqual(filtered["x-kpsdk-cd"], "abc")
        self.assertNotIn("set-cookie", filtered)

        self.assertTrue(looks_like_challenge(429, {"x-kpsdk-ct": "tok"}, "", "<html><script src='/ips.js'></script></html>"))
        self.assertTrue(looks_like_challenge(403, {"cf-mitigated": "challenge"}, "Just a moment...", "<html><body>Checking</body></html>"))
        self.assertFalse(looks_like_challenge(200, {"content-type": "text/html"}, "Hotel Reservations", "<html><body><h1>Welcome to Hyatt Hotels</h1>" + ("room details " * 40) + "</body></html>"))

        # Simulate Kasada 429 initial response -> JS challenge reload -> 200 real page,
        # plus a transient "page is navigating" error on page.content().
        class FakeRequest:
            def __init__(self, is_nav: bool) -> None:
                self._is_nav = is_nav

            def is_navigation_request(self) -> bool:
                return self._is_nav

        class FakeResponse:
            def __init__(self, status: int, headers: dict[str, str], url: str, frame: object, is_nav: bool = True) -> None:
                self.status = status
                self.headers = headers
                self.url = url
                self.frame = frame
                self.request = FakeRequest(is_nav)

        class FakePage:
            def __init__(self) -> None:
                self.main_frame = object()
                self.sub_frame = object()
                self.url = "https://example.com/hotels"
                self._listeners: list = []
                self._step = 0
                self._content_calls = 0

            def on(self, event: str, fn) -> None:
                if event == "response":
                    self._listeners.append(fn)

            def _emit(self, resp: FakeResponse) -> None:
                for fn in self._listeners:
                    fn(resp)

            def goto(self, url: str, wait_until: str = "load", timeout: int = 10000):
                initial = FakeResponse(429, {"x-kpsdk-ct": "tok", "content-type": "text/html"}, url, self.main_frame, True)
                self._emit(initial)
                # Subframe 200 must NOT overwrite main_frame 429!
                self._emit(FakeResponse(200, {"content-type": "text/html"}, "https://sub.example.com", self.sub_frame, True))
                return initial

            def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:
                return

            def wait_for_timeout(self, ms: int) -> None:
                self._step += 1
                if self._step == 1:
                    # Challenge solves and main frame reloads to 200!
                    self._emit(
                        FakeResponse(
                            200,
                            {"content-type": "text/html; charset=utf-8"},
                            "https://example.com/hotels/nyc",
                            self.main_frame,
                            True,
                        )
                    )
                    self.url = "https://example.com/hotels/nyc"

            def content(self) -> str:
                self._content_calls += 1
                if self._content_calls == 2:
                    raise RuntimeError("Page.content: Unable to retrieve content because the page is navigating and changing the content.")
                if self._step == 0:
                    return "<html><head><title></title></head><body><script src='/ips.js'></script></body></html>"
                return "<html><head><title>NYC Hotels</title></head><body><h1>Real Hotel Listings</h1>" + ("room rate " * 50) + "</body></html>"

            def title(self) -> str:
                return "" if self._step == 0 else "NYC Hotels"

        page = FakePage()
        res = navigate_and_capture_playwright_sync(
            page,
            ScrapeRequest(url="https://example.com/hotels", timeout_ms=10000),
            max_challenge_settle_sec=5.0,
        )
        self.assertEqual(res.http_status, 200)
        self.assertEqual(res.final_url, "https://example.com/hotels/nyc")
        self.assertEqual(res.title, "NYC Hotels")
        self.assertNotIn("x-kpsdk-ct", res.headers_subset)
        self.assertIn("Real Hotel Listings", res.html)

    def test_goto_reserves_capture_budget_and_rescues_loaded_dom_on_load_timeout(self) -> None:
        from _shared.py_runtime import navigate_and_capture_playwright_sync

        seen_goto_timeouts: list[int] = []
        networkidle_called = False

        class FakeFrame:
            pass

        class FakeRequest:
            def is_navigation_request(self) -> bool:
                return True

        class FakeResponse:
            def __init__(self, status: int, headers: dict[str, str], url: str, frame: object) -> None:
                self.status = status
                self.headers = headers
                self.url = url
                self.frame = frame
                self.request = FakeRequest()

        class FakePage:
            def __init__(self) -> None:
                self.main_frame = FakeFrame()
                self._listeners: list[object] = []
                self.url = "https://example.com/slow-pixel"

            def on(self, event: str, fn: object) -> None:
                if event == "response":
                    self._listeners.append(fn)

            def goto(self, url: str, wait_until: str = "load", timeout: int = 30000) -> object:
                seen_goto_timeouts.append(timeout)
                resp = FakeResponse(200, {"content-type": "text/html"}, url, self.main_frame)
                for fn in self._listeners:
                    fn(resp)  # type: ignore[operator]
                raise TimeoutError(f"Page.goto: Timeout {timeout}ms exceeded.")

            def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:
                nonlocal networkidle_called
                if state == "networkidle":
                    networkidle_called = True

            def content(self) -> str:
                return "<html><head><title>Loaded Page</title></head><body><h1>Catalog</h1>" + ("item " * 80) + "</body></html>"

            def title(self) -> str:
                return "Loaded Page"

        res = navigate_and_capture_playwright_sync(
            FakePage(),
            ScrapeRequest(url="https://example.com/slow-pixel", timeout_ms=30000),
        )
        self.assertEqual(res.http_status, 200)
        self.assertEqual(res.title, "Loaded Page")
        self.assertIn("Catalog", res.html)
        self.assertFalse(networkidle_called)
        self.assertEqual(len(seen_goto_timeouts), 1)
        # Must reserve ~4s capture budget inside the 30s scrape deadline.
        self.assertLessEqual(seen_goto_timeouts[0], 26500)
        self.assertGreaterEqual(seen_goto_timeouts[0], 24000)

    def test_run_scrape_in_subprocess_success_error_and_sigterm_immune_hang_cleanup(self) -> None:
        import os
        import tempfile
        from _shared.py_runtime import run_scrape_in_subprocess

        shared_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            worker_script = os.path.join(tmpdir, "fake_worker.py")
            pid_file = os.path.join(tmpdir, "grandchild.pid")
            with open(worker_script, "w", encoding="utf-8") as fh:
                fh.write(
                    f"""import os, signal, subprocess, sys, time
sys.path.insert(0, {shared_dir!r})
from _shared.py_runtime import ScrapeRequest, ScrapeResult, run_worker_cli

def worker(req: ScrapeRequest) -> ScrapeResult:
    if req.url.endswith("/ok"):
        return ScrapeResult(
            http_status=200,
            final_url=req.url,
            title="Subprocess OK",
            content_type="text/html",
            body_bytes=42,
            headers_subset={{"content-type": "text/html"}},
            html="<html><title>Subprocess OK</title><body>hi</body></html>",
            screenshot_bytes=b"PNGDATA",
        )
    if req.url.endswith("/err"):
        raise RuntimeError(f"boom via {{req.proxy_url}}")
    if req.url.endswith("/hang"):
        # Spawn a grandchild ignoring SIGTERM to verify SIGKILL process-group cleanup.
        gc = subprocess.Popen(
            [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
            start_new_session=True,
        )
        with open({pid_file!r}, "w", encoding="utf-8") as pf:
            pf.write(str(gc.pid))
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(60)
    if req.url.endswith("/crash"):
        # Emit >4096 bytes of stderr with proxy credentials crossing the 4096-byte boundary.
        sys.stderr.write("X" * 4088 + req.proxy_url + "\\n")
        sys.stderr.flush()
        os._exit(2)
    raise RuntimeError("unexpected")

if __name__ == "__main__":
    raise SystemExit(run_worker_cli(worker))
"""
                )

            ok = run_scrape_in_subprocess(
                worker_script,
                ScrapeRequest(url="https://example.com/ok", timeout_ms=5000, capture_screenshot=True),
                adapter_slug="fake",
                grace_sec=2.0,
            )
            self.assertEqual(ok.http_status, 200)
            self.assertEqual(ok.title, "Subprocess OK")
            self.assertEqual(ok.screenshot_bytes, b"PNGDATA")

            err = run_scrape_in_subprocess(
                worker_script,
                ScrapeRequest(
                    url="https://example.com/err",
                    proxy_url="http://secretuser:secretpass@proxy.invalid:8080",
                    timeout_ms=5000,
                ),
                adapter_slug="fake",
                grace_sec=2.0,
            )
            self.assertEqual(err.error_kind, "proxy_error")
            self.assertNotIn("secretuser", err.error_message)
            self.assertNotIn("secretpass", err.error_message)

            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                run_scrape_in_subprocess(
                    worker_script,
                    ScrapeRequest(url="https://example.com/hang", timeout_ms=200),
                    adapter_slug="fake",
                    grace_sec=0.5,
                )
            elapsed = time.monotonic() - t0
            # Total wall time including SIGTERM wait + SIGKILL must stay within budget (+small OS jitter).
            self.assertLess(elapsed, 1.05)
            # Grandchild PID written before hang MUST be dead after process-group SIGKILL.
            with open(pid_file, "r", encoding="utf-8") as pf:
                gc_pid = int(pf.read().strip())
            # Wait briefly for kernel reap/exit visibility.
            alive = True
            for _ in range(20):
                try:
                    os.kill(gc_pid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive, f"grandchild pid {gc_pid} survived SIGKILL process-group cleanup")

            # Raw crash stderr (including credential split across 4096B boundary) must NOT leak.
            with self.assertRaises(RuntimeError) as crash_ctx:
                run_scrape_in_subprocess(
                    worker_script,
                    ScrapeRequest(
                        url="https://example.com/crash",
                        proxy_url="http://bounduser:boundsecretpass@proxy.invalid:8080",
                        timeout_ms=5000,
                    ),
                    adapter_slug="fake",
                    grace_sec=2.0,
                )
            crash_msg = str(crash_ctx.exception)
            self.assertIn("exit_code=2", crash_msg)
            self.assertNotIn("bounduser", crash_msg)
            self.assertNotIn("boundsec", crash_msg)
            self.assertNotIn("XXXX", crash_msg)

    def test_short_remaining_budget_never_overruns_deadline(self) -> None:
        from _shared.py_runtime import _compute_goto_timeout_ms, navigate_and_capture_playwright_sync

        tight_deadline = time.monotonic() + 0.05
        goto_ms = _compute_goto_timeout_ms(tight_deadline, 30.0)
        self.assertGreaterEqual(goto_ms, 1)
        self.assertLessEqual(goto_ms, 50)

        # Verify already-captured partial_html from goto timeout fallback is reused
        # without requiring a second page.content() call.
        content_calls = {"n": 0}

        class FakeFrame:
            pass

        class FakeRequest:
            def is_navigation_request(self) -> bool:
                return True

        class FakeResponse:
            def __init__(self, status: int, url: str, frame: object) -> None:
                self.status = status
                self.headers = {"content-type": "text/html"}
                self.url = url
                self.frame = frame
                self.request = FakeRequest()

        class FakePage:
            def __init__(self) -> None:
                self.main_frame = FakeFrame()
                self._listeners: list[object] = []
                self.url = "https://example.com/bounded"

            def on(self, event: str, fn: object) -> None:
                if event == "response":
                    self._listeners.append(fn)

            def goto(self, url: str, wait_until: str = "load", timeout: int = 30000) -> object:
                for fn in self._listeners:
                    fn(FakeResponse(200, url, self.main_frame))  # type: ignore[operator]
                raise TimeoutError(f"Page.goto: Timeout {timeout}ms exceeded.")

            def content(self) -> str:
                content_calls["n"] += 1
                if content_calls["n"] == 1:
                    return "<html><body><h1>Rescued Once</h1>" + ("data " * 60) + "</body></html>"
                raise TimeoutError("second DOM read timed out")

            def title(self) -> str:
                return "Bounded Title"

        res = navigate_and_capture_playwright_sync(
            FakePage(),
            ScrapeRequest(url="https://example.com/bounded", timeout_ms=5000),
        )
        self.assertEqual(res.http_status, 200)
        self.assertEqual(res.title, "Bounded Title")
        self.assertIn("Rescued Once", res.html)
        self.assertEqual(content_calls["n"], 1)

    def test_scrapling_worker_rescues_domcontentloaded_on_load_timeout(self) -> None:
        import importlib.util
        import os
        import sys
        import types

        # Stub scrapling.fetchers.StealthySession to simulate HTTP 200 + domcontentloaded
        # followed by Page.goto load timeout before page_action runs.
        class FakeFrame:
            pass

        class FakeRequest:
            def is_navigation_request(self) -> bool:
                return True

        class FakeResponse:
            def __init__(self, status: int, url: str, frame: object) -> None:
                self.status = status
                self.headers = {"content-type": "text/html; charset=utf-8"}
                self.url = url
                self.frame = frame
                self.request = FakeRequest()

        class FakePage:
            def __init__(self, url: str) -> None:
                self.main_frame = FakeFrame()
                self.url = url
                self._listeners: dict[str, list[object]] = {}
                self.emit_during_title = False

            def on(self, event: str, fn: object) -> None:
                self._listeners.setdefault(event, []).append(fn)

            def emit(self, event: str, *args: object) -> None:
                for fn in self._listeners.get(event, []):
                    fn(*args)  # type: ignore[operator]

            def content(self) -> str:
                return "<html><head><title>DCL Rescued</title></head><body><h1>Catalog</h1>" + ("item " * 60) + "</body></html>"

            def title(self) -> str:
                if self.emit_during_title:
                    later = FakeResponse(403, "https://example.com/blocked", self.main_frame)
                    later.headers = {"content-type": "text/html", "cf-mitigated": "challenge"}
                    self.emit("response", later)
                return "DCL Rescued"

        mode = {"case": "dcl_then_later_nav"}

        class FakeStealthySession:
            def __init__(self, **kwargs: object) -> None:
                self.kwargs = kwargs

            def __enter__(self) -> "FakeStealthySession":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def fetch(self, url: str, timeout: int = 30000) -> object:
                assert self.kwargs.get("retries") == 1
                page = FakePage(url)
                page_setup = self.kwargs.get("page_setup")
                if callable(page_setup):
                    page_setup(page)
                if mode["case"] == "dcl_then_later_nav":
                    page.emit("response", FakeResponse(200, url, page.main_frame))
                    page.emit("domcontentloaded")
                    # A subsequent navigation 403 must NOT overwrite the snapshot's 200 metadata.
                    later = FakeResponse(403, "https://example.com/blocked", page.main_frame)
                    later.headers = {"content-type": "text/html", "cf-mitigated": "challenge"}
                    page.emit("response", later)
                elif mode["case"] == "nav_during_title":
                    page.emit_during_title = True
                    page.emit("response", FakeResponse(200, url, page.main_frame))
                    page.emit("domcontentloaded")
                elif mode["case"] == "blank_url":
                    page.url = "about:blank"
                    page.emit("response", FakeResponse(200, "", page.main_frame))
                    page.emit("domcontentloaded")
                elif mode["case"] == "resp_without_dcl":
                    page.emit("response", FakeResponse(200, url, page.main_frame))
                raise TimeoutError(f"Page.goto: Timeout {timeout}ms exceeded.")

        fake_scrapling = types.ModuleType("scrapling")
        fake_fetchers = types.ModuleType("scrapling.fetchers")
        fake_fetchers.StealthySession = FakeStealthySession  # type: ignore[attr-defined]
        prev_scrapling = sys.modules.get("scrapling")
        prev_fetchers = sys.modules.get("scrapling.fetchers")
        sys.modules["scrapling"] = fake_scrapling
        sys.modules["scrapling.fetchers"] = fake_fetchers
        try:
            scrapling_path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "scrapling",
                "app.py",
            )
            spec = importlib.util.spec_from_file_location("_test_scrapling_app", scrapling_path)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)

            res = mod._scrape_in_worker(ScrapeRequest(url="https://example.com/slow-asset", timeout_ms=5000))
            self.assertEqual(res.http_status, 200)
            self.assertNotIn("cf-mitigated", res.headers_subset)
            self.assertEqual(res.title, "DCL Rescued")
            self.assertIn("Catalog", res.html)

            # A later 403 arriving mid-snapshot (during page.title()) must abort the snapshot
            # rather than pairing earlier HTML with the later 403 status/headers.
            mode["case"] = "nav_during_title"
            with self.assertRaises(TimeoutError):
                mod._scrape_in_worker(ScrapeRequest(url="https://example.com/racy", timeout_ms=5000))

            # Snapshot with blank/missing URL must NOT substitute req.url to pass validation.
            mode["case"] = "blank_url"
            with self.assertRaises(TimeoutError):
                mod._scrape_in_worker(ScrapeRequest(url="https://example.com/blank", timeout_ms=5000))

            # HTTP 200 without domcontentloaded snapshot must preserve TimeoutError.
            mode["case"] = "resp_without_dcl"
            with self.assertRaises(TimeoutError):
                mod._scrape_in_worker(ScrapeRequest(url="https://example.com/no-dcl", timeout_ms=5000))

            mode["case"] = "dead"
            with self.assertRaises(TimeoutError):
                mod._scrape_in_worker(ScrapeRequest(url="https://example.com/dead", timeout_ms=5000))
        finally:
            if prev_scrapling is None:
                sys.modules.pop("scrapling", None)
            else:
                sys.modules["scrapling"] = prev_scrapling
            if prev_fetchers is None:
                sys.modules.pop("scrapling.fetchers", None)
            else:
                sys.modules["scrapling.fetchers"] = prev_fetchers

    def test_expanded_looks_like_challenge_patterns(self) -> None:
        from _shared.py_runtime import looks_like_challenge

        self.assertTrue(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Amazon.com",
                "<html><head><title>Amazon.com</title></head><body><h4>Click the button below to continue shopping</h4></body></html>",
            )
        )
        self.assertTrue(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Amazon.com",
                "<html><body><p>Enter the characters you see below</p></body></html>",
            )
        )
        self.assertTrue(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Client Challenge",
                "<html><head><title>Client Challenge</title></head><body>Loading...</body></html>",
            )
        )
        self.assertTrue(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Security Check",
                "<html><body><div>Verifying the device, please wait...</div></body></html>",
            )
        )
        large_real = (
            "<html><head><title>Catalog</title></head><body><h1>Catalog</h1>"
            + ("Genuine storefront item description and reviews. " * 1400)
            + "</body></html>"
        )
        self.assertFalse(looks_like_challenge(200, {"content-type": "text/html"}, "Catalog", large_real))

        # HTTP 200 storefront with normal visible text + hidden DOM elements containing each
        # new phrase must NOT trigger challenge settle when rendered text is available.
        storefront_rendered = "Welcome to Acme Store. Browse running shoes, jackets, and outdoor gear in stock today."
        for hidden_phrase in (
            "Click the button below to continue shopping",
            "Client Challenge",
            "Verifying the device",
        ):
            storefront_html = (
                f'<html><head><title>Acme Store</title></head><body>'
                f'<div style="display:none">{hidden_phrase}</div>'
                f"<main>{storefront_rendered}</main></body></html>"
            )
            self.assertFalse(
                looks_like_challenge(
                    200,
                    {"content-type": "text/html"},
                    "Acme Store",
                    storefront_html,
                    storefront_rendered,
                ),
                msg=f"hidden phrase {hidden_phrase!r} must not stall genuine storefront",
            )

        # HTTP 200 guide titled "Verifying the Device — Setup Guide" with rich visible body
        # must NOT trigger challenge settle (with or without rendered_text).
        guide_text = (
            "Verifying the Device — Setup Guide. "
            + (
                "Follow these step-by-step instructions to pair your hardware token, confirm "
                "certificate trust, and validate connectivity across your local network. "
                * 6
            )
        ).strip()
        guide_html = (
            "<html><head><title>Verifying the Device — Setup Guide</title></head><body>"
            f"<article><h1>Verifying the Device — Setup Guide</h1><p>{guide_text}</p></article></body></html>"
        )
        self.assertFalse(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Verifying the Device — Setup Guide",
                guide_html,
                guide_text,
            )
        )
        self.assertFalse(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Verifying the Device — Setup Guide",
                guide_html,
            )
        )

        # Actual thin interstitials with rendered text MUST still trigger challenge settle.
        self.assertTrue(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Amazon.com",
                "<html><head><title>Amazon.com</title></head><body><h4>Click the button below to continue shopping</h4><button>Continue shopping</button></body></html>",
                "Click the button below to continue shopping Continue shopping",
            )
        )
        self.assertTrue(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Client Challenge",
                "<html><head><title>Client Challenge</title></head><body>Please wait...</body></html>",
                "Please wait...",
            )
        )
        self.assertTrue(
            looks_like_challenge(
                200,
                {"content-type": "text/html"},
                "Security Check",
                "<html><body><div>Verifying the device...</div></body></html>",
                "Verifying the device...",
            )
        )

    def test_rendered_inner_text_preferred_over_hidden_dom_and_preserved_across_server_and_worker(self) -> None:
        import asyncio
        from _shared.py_runtime import (
            navigate_and_capture_playwright_async,
            navigate_and_capture_playwright_sync,
            run_scrape_in_subprocess,
        )

        hidden_html = (
            "<html><head><title>Blank Shell</title></head><body>"
            '<div style="display:none">'
            + ("Long hidden boilerplate navigation text that must not pass as visible text. " * 20)
            + "</div></body></html>"
        )

        class FakeFrame:
            pass

        class FakeRequest:
            def is_navigation_request(self) -> bool:
                return True

        class FakeResponse:
            def __init__(self, status: int, url: str, frame: object) -> None:
                self.status = status
                self.headers = {"content-type": "text/html; charset=utf-8"}
                self.url = url
                self.frame = frame
                self.request = FakeRequest()

        class BlankSyncPage:
            def __init__(self) -> None:
                self.main_frame = FakeFrame()
                self.url = "https://example.com/blank-shell"
                self._listeners: list[object] = []

            def on(self, event: str, fn: object) -> None:
                if event == "response":
                    self._listeners.append(fn)

            def goto(self, url: str, wait_until: str = "load", timeout: int = 5000) -> object:
                resp = FakeResponse(200, url, self.main_frame)
                for fn in self._listeners:
                    fn(resp)  # type: ignore[operator]
                return resp

            def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:
                return

            def evaluate(self, _expr: str) -> dict[str, object]:
                return {
                    "html": hidden_html,
                    "innerText": "",
                    "title": "Blank Shell",
                    "url": "https://example.com/blank-shell",
                }

        # 1. Sync capture + HTTP AdapterServer round-trip MUST preserve empty visible_text_sample.
        srv, base_url = _start_test_server(
            lambda req: navigate_and_capture_playwright_sync(
                BlankSyncPage(), req, max_challenge_settle_sec=0.0
            ),
            supports_screenshots=True,
            cgroup_paths=("/nonexistent",),
        )
        try:
            status, body = _post_scrape(
                base_url,
                {"url": "https://example.com/blank-shell", "timeout_ms": 5000, "capture_screenshot": False},
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["http_status"], 200)
            self.assertEqual(body["title"], "Blank Shell")
            self.assertEqual(body["visible_text_sample"], "")
            self.assertEqual(body["body_bytes"], len(hidden_html.encode("utf-8")))
            self.assertIs(body["visible_text_is_rendered"], True)
        finally:
            srv.shutdown()
            srv.server_close()

        # 2. Subprocess worker boundary MUST preserve visible_text_is_rendered=True so parent
        # _build_scrape_response does not re-extract hidden DOM text.
        shared_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            worker_script = os.path.join(tmpdir, "blank_worker.py")
            with open(worker_script, "w", encoding="utf-8") as fh:
                fh.write(
                    f"""import sys
sys.path.insert(0, {shared_dir!r})
from _shared.py_runtime import ScrapeRequest, ScrapeResult, run_worker_cli

def worker(req: ScrapeRequest) -> ScrapeResult:
    return ScrapeResult(
        http_status=200,
        final_url=req.url,
        title="Blank Worker",
        content_type="text/html",
        body_bytes={len(hidden_html.encode("utf-8"))},
        visible_text_sample="",
        visible_text_is_rendered=True,
        headers_subset={{"content-type": "text/html"}},
        html={hidden_html!r},
    )

if __name__ == "__main__":
    raise SystemExit(run_worker_cli(worker))
"""
                )
            worker_res = run_scrape_in_subprocess(
                worker_script,
                ScrapeRequest(url="https://example.com/blank-worker", timeout_ms=5000),
                adapter_slug="blank-worker",
                grace_sec=2.0,
            )
            self.assertTrue(worker_res.visible_text_is_rendered)
            self.assertEqual(worker_res.visible_text_sample, "")

        # 3. Async path with JS eval failure falls back cleanly to HTML extraction.
        class EvalFailAsyncPage:
            def __init__(self) -> None:
                self.main_frame = FakeFrame()
                self.url = "https://example.com/eval-fail"

            def on(self, event: str, fn: object) -> None:
                return

            async def evaluate(self, _expr: str) -> object:
                raise RuntimeError("evaluate blocked by CSP")

            async def content(self) -> str:
                return "<html><head><title>Fallback</title></head><body><h1>Fallback Text</h1></body></html>"

            async def title(self) -> str:
                return "Fallback"

        async_res = asyncio.run(
            navigate_and_capture_playwright_async(
                EvalFailAsyncPage(),
                ScrapeRequest(url="https://example.com/eval-fail", timeout_ms=5000),
                skip_goto=True,
                max_challenge_settle_sec=0.0,
            )
        )
        self.assertFalse(async_res.visible_text_is_rendered)
        self.assertEqual(async_res.visible_text_sample, "Fallback Text")

    def test_screenshot_navigation_retry_resynchronizes_sync_and_async(self) -> None:
        import asyncio
        from _shared.py_runtime import (
            navigate_and_capture_playwright_async,
            navigate_and_capture_playwright_sync,
            read_rendered_snapshot_async,
        )

        class FakeFrame:
            pass

        class FakeRequest:
            def is_navigation_request(self) -> bool:
                return True

        class FakeResponse:
            def __init__(self, status: int, headers: dict[str, str], url: str, frame: object) -> None:
                self.status = status
                self.headers = headers
                self.url = url
                self.frame = frame
                self.request = FakeRequest()

        class RetrySyncPage:
            def __init__(self) -> None:
                self.main_frame = FakeFrame()
                self.url = "https://example.com/challenge"
                self._listeners: list[object] = []
                self.stage = "pre"
                self.shot_attempts = 0

            def on(self, event: str, fn: object) -> None:
                if event == "response":
                    self._listeners.append(fn)

            def _emit(self, resp: FakeResponse) -> None:
                for fn in self._listeners:
                    fn(resp)  # type: ignore[operator]

            def goto(self, url: str, wait_until: str = "load", timeout: int = 5000) -> object:
                resp = FakeResponse(403, {"cf-mitigated": "challenge", "content-type": "text/html"}, url, self.main_frame)
                self._emit(resp)
                return resp

            def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:
                return

            def evaluate(self, _expr: str) -> dict[str, object]:
                if self.stage == "pre":
                    return {
                        "html": "<html><head><title>Old Challenge</title></head><body>Checking</body></html>",
                        "innerText": "Checking",
                        "title": "Old Challenge",
                        "url": "https://example.com/challenge",
                    }
                return {
                    "html": "<html><head><title>Final Product</title></head><body><h1>Shoes $120</h1></body></html>",
                    "innerText": "Shoes $120",
                    "title": "Final Product",
                    "url": "https://example.com/product/99",
                }

            def screenshot(self, **_kwargs: object) -> bytes:
                self.shot_attempts += 1
                if self.shot_attempts == 1:
                    self.stage = "post"
                    self.url = "https://example.com/product/99"
                    self._emit(
                        FakeResponse(
                            200,
                            {"content-type": "text/html; charset=utf-8", "server": "origin"},
                            self.url,
                            self.main_frame,
                        )
                    )
                    raise RuntimeError("Page.screenshot: execution context was destroyed because the page is navigating")
                return b"POST_RETRY_SYNC_PNG"

        sync_page = RetrySyncPage()
        sync_res = navigate_and_capture_playwright_sync(
            sync_page,
            ScrapeRequest(url="https://example.com/challenge", timeout_ms=8000, capture_screenshot=True),
            max_challenge_settle_sec=0.0,
        )
        self.assertEqual(sync_page.shot_attempts, 2)
        self.assertEqual(sync_res.screenshot_bytes, b"POST_RETRY_SYNC_PNG")
        self.assertEqual(sync_res.http_status, 200)
        self.assertEqual(sync_res.final_url, "https://example.com/product/99")
        self.assertEqual(sync_res.title, "Final Product")
        self.assertEqual(sync_res.visible_text_sample, "Shoes $120")
        self.assertTrue(sync_res.visible_text_is_rendered)
        self.assertNotIn("cf-mitigated", sync_res.headers_subset)
        self.assertEqual(sync_res.headers_subset.get("server"), "origin")

        class RetryAsyncPage(RetrySyncPage):
            async def goto(self, url: str, wait_until: str = "load", timeout: int = 5000) -> object:  # type: ignore[override]
                return super().goto(url, wait_until=wait_until, timeout=timeout)

            async def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:  # type: ignore[override]
                return

            async def evaluate(self, expr: str) -> dict[str, object]:  # type: ignore[override]
                return super().evaluate(expr)

            async def screenshot(self, **kwargs: object) -> bytes:  # type: ignore[override]
                return super().screenshot(**kwargs)

        async_page = RetryAsyncPage()
        async_res = asyncio.run(
            navigate_and_capture_playwright_async(
                async_page,
                ScrapeRequest(url="https://example.com/challenge", timeout_ms=8000, capture_screenshot=True),
                max_challenge_settle_sec=0.0,
            )
        )
        self.assertEqual(async_page.shot_attempts, 2)
        self.assertEqual(async_res.http_status, 200)
        self.assertEqual(async_res.final_url, "https://example.com/product/99")
        self.assertEqual(async_res.title, "Final Product")
        self.assertEqual(async_res.visible_text_sample, "Shoes $120")
        self.assertEqual(async_res.screenshot_bytes, b"POST_RETRY_SYNC_PNG")

        # Async read_rendered_snapshot_async must strictly respect tight deadline without overrun.
        class SlowAsyncEvalPage:
            url = "https://example.com/slow"

            async def evaluate(self, _expr: str) -> dict[str, object]:
                await asyncio.sleep(0.5)
                return {"html": "<html>late</html>", "innerText": "late", "title": "Late", "url": self.url}

        t0 = time.monotonic()
        snap = asyncio.run(
            read_rendered_snapshot_async(
                SlowAsyncEvalPage(),
                deadline=time.monotonic() + 0.05,
                retries=1,
                fallback_html="<html><body>cached</body></html>",
                allow_content_fallback=False,
            )
        )
        self.assertLess(time.monotonic() - t0, 0.2)
        self.assertEqual(snap["html"], "<html><body>cached</body></html>")
        self.assertFalse(snap["has_inner_text"])

    def test_custom_browser_adapters_atomic_snapshot_and_post_screenshot_sync(self) -> None:
        import asyncio

        # 1. chrome-cdp: post-screenshot navigation retry re-syncs DOM, innerText, status, and headers.
        cdp_mod = _load_chrome_cdp_module()

        class FakeCDP:
            def __init__(self) -> None:
                self.main_status = 403
                self.main_headers = {"cf-mitigated": "challenge", "content-type": "text/html"}
                self.final_url = "https://example.com/old"
                self.nav_seq = 1
                self.stage = "pre"
                self.shot_calls = 0

            def drain_events(self, _deadline: float, stop_predicate: object = None) -> None:
                return

            def call(self, method: str, params: dict | None = None, timeout_sec: float = 5.0) -> dict:
                if method == "Page.captureScreenshot":
                    self.shot_calls += 1
                    if self.shot_calls == 1:
                        self.stage = "post"
                        self.main_status = 200
                        self.main_headers = {"content-type": "text/html", "server": "app-v2"}
                        self.final_url = "https://example.com/hydrated"
                        self.nav_seq = 2
                        raise RuntimeError("execution context was destroyed while page is navigating")
                    return {"data": base64.b64encode(b"CDP_POST_PNG").decode("ascii")}
                if method == "Runtime.evaluate":
                    if self.stage == "pre":
                        payload = {
                            "html": "<html><body><div style='display:none'>hidden</div></body></html>",
                            "innerText": "",
                            "title": "Old",
                            "url": "https://example.com/old",
                        }
                    else:
                        payload = {
                            "html": "<html><body><h1>Hydrated App</h1></body></html>",
                            "innerText": "Hydrated App",
                            "title": "Hydrated",
                            "url": "https://example.com/hydrated",
                        }
                    return {"result": {"value": json.dumps(payload)}}
                return {}

        fake_cdp = FakeCDP()
        deadline = time.monotonic() + 5.0
        pre_snap = cdp_mod._read_cdp_snapshot(fake_cdp, deadline)
        self.assertEqual(pre_snap["status"], 403)
        self.assertTrue(pre_snap["has_inner_text"])
        self.assertEqual(pre_snap["inner_text"], "")

        shot_bytes, post_snap = cdp_mod._capture_cdp_screenshot_and_sync(
            fake_cdp,
            ScrapeRequest(url="https://example.com/old", timeout_ms=5000, capture_screenshot=True),
            pre_snap,
            deadline,
        )
        self.assertEqual(fake_cdp.shot_calls, 2)
        self.assertEqual(shot_bytes, b"CDP_POST_PNG")
        self.assertEqual(post_snap["status"], 200)
        self.assertEqual(post_snap["title"], "Hydrated")
        self.assertEqual(post_snap["inner_text"], "Hydrated App")
        self.assertEqual(post_snap["url"], "https://example.com/hydrated")
        self.assertEqual(post_snap["headers"].get("server"), "app-v2")

        # 2. zendriver: _wait_for_document_ready waits for document.readyState == "complete"
        # and _capture_zendriver_screenshot_and_sync re-reads post-screenshot snapshot.
        zd_stub = types.ModuleType("zendriver")
        zd_stub.cdp = types.SimpleNamespace()  # type: ignore[attr-defined]
        prev_zd = sys.modules.get("zendriver")
        sys.modules["zendriver"] = zd_stub
        try:
            zd_path = Path(ADAPTERS_DIR) / "zendriver" / "app.py"
            zd_spec = importlib.util.spec_from_file_location("_test_zendriver_app", zd_path)
            assert zd_spec is not None and zd_spec.loader is not None
            zd_mod = importlib.util.module_from_spec(zd_spec)
            zd_spec.loader.exec_module(zd_mod)

            class FakeZDPage:
                def __init__(self) -> None:
                    self.url = "https://example.com/zd"
                    self.ready_polls = 0
                    self.hydrated = False

                async def evaluate(self, expr: str) -> object:
                    if expr == "document.readyState":
                        self.ready_polls += 1
                        return "interactive" if self.ready_polls == 1 else "complete"
                    if not self.hydrated:
                        return json.dumps({
                            "html": "<html><body><div style='display:none'>Hidden</div></body></html>",
                            "innerText": "",
                            "title": "Shell",
                            "url": "https://example.com/zd",
                        })
                    return json.dumps({
                        "html": "<html><body><main>Rendered ZD Content</main></body></html>",
                        "innerText": "Rendered ZD Content",
                        "title": "Loaded ZD",
                        "url": "https://example.com/zd/ready",
                    })

                async def screenshot_b64(self, format: str = "png") -> str:
                    self.hydrated = True
                    self.url = "https://example.com/zd/ready"
                    return base64.b64encode(b"ZD_PNG").decode("ascii")

            zd_page = FakeZDPage()
            zd_cap = {"status": 200, "headers": {"content-type": "text/html"}, "url": "https://example.com/zd", "nav_seq": 1}
            zd_deadline = time.monotonic() + 5.0
            asyncio.run(zd_mod._wait_for_document_ready(zd_page, zd_deadline, max_wait_sec=2.0))
            self.assertEqual(zd_page.ready_polls, 2)

            zd_pre = asyncio.run(zd_mod._read_zendriver_snapshot(zd_page, zd_cap, zd_deadline))
            self.assertEqual(zd_pre["inner_text"], "")
            self.assertTrue(zd_pre["has_inner_text"])

            zd_shot, zd_post = asyncio.run(
                zd_mod._capture_zendriver_screenshot_and_sync(
                    zd_page,
                    ScrapeRequest(url="https://example.com/zd", timeout_ms=5000, capture_screenshot=True),
                    zd_cap,
                    zd_pre,
                    zd_deadline,
                )
            )
            self.assertEqual(zd_shot, b"ZD_PNG")
            self.assertEqual(zd_post["title"], "Loaded ZD")
            self.assertEqual(zd_post["inner_text"], "Rendered ZD Content")
            self.assertEqual(zd_post["url"], "https://example.com/zd/ready")
        finally:
            if prev_zd is None:
                sys.modules.pop("zendriver", None)
            else:
                sys.modules["zendriver"] = prev_zd

        # 3. botasaurus: atomic run_js snapshot + post-screenshot re-sync.
        bota_stub = types.ModuleType("botasaurus_driver")
        bota_stub.Driver = object  # type: ignore[attr-defined]
        prev_bota = sys.modules.get("botasaurus_driver")
        sys.modules["botasaurus_driver"] = bota_stub
        try:
            bota_path = Path(ADAPTERS_DIR) / "botasaurus" / "app.py"
            bota_spec = importlib.util.spec_from_file_location("_test_botasaurus_app", bota_path)
            assert bota_spec is not None and bota_spec.loader is not None
            bota_mod = importlib.util.module_from_spec(bota_spec)
            bota_spec.loader.exec_module(bota_mod)

            class FakeBotaDriver:
                def __init__(self) -> None:
                    self.current_url = "https://example.com/bota"
                    self.stage = "pre"

                def run_js(self, _script: str) -> str:
                    if self.stage == "pre":
                        return json.dumps({
                            "html": "<html><body><div style='display:none'>hidden</div></body></html>",
                            "innerText": "",
                            "title": "Pre",
                            "url": "https://example.com/bota",
                        })
                    return json.dumps({
                        "html": "<html><body><h1>Post Shot</h1></body></html>",
                        "innerText": "Post Shot",
                        "title": "Post",
                        "url": "https://example.com/bota/done",
                    })

                def save_screenshot(self, path: str) -> None:
                    self.stage = "post"
                    self.current_url = "https://example.com/bota/done"
                    with open(path, "wb") as fh:
                        fh.write(b"BOTA_PNG")

            bota_drv = FakeBotaDriver()
            bota_cap = {"status": 200, "headers": {"content-type": "text/html"}, "url": "https://example.com/bota", "nav_seq": 1}
            bota_dl = time.monotonic() + 5.0
            bota_pre = bota_mod._read_botasaurus_snapshot(bota_drv, bota_cap, bota_dl)
            self.assertEqual(bota_pre["inner_text"], "")
            bota_shot, bota_post = bota_mod._capture_botasaurus_screenshot_and_sync(
                bota_drv,
                ScrapeRequest(url="https://example.com/bota", timeout_ms=5000, capture_screenshot=True),
                bota_cap,
                bota_pre,
                bota_dl,
            )
            self.assertEqual(bota_shot, b"BOTA_PNG")
            self.assertEqual(bota_post["inner_text"], "Post Shot")
            self.assertEqual(bota_post["url"], "https://example.com/bota/done")
        finally:
            if prev_bota is None:
                sys.modules.pop("botasaurus_driver", None)
            else:
                sys.modules["botasaurus_driver"] = prev_bota

        # 4. seleniumbase: atomic evaluate snapshot + post-screenshot navigation-retry re-sync.
        mycdp_stub = types.ModuleType("mycdp")
        mycdp_stub.page = types.SimpleNamespace(capture_screenshot=lambda format_="png": ("shot", format_))  # type: ignore[attr-defined]
        mycdp_stub.fetch = types.SimpleNamespace()  # type: ignore[attr-defined]
        mycdp_stub.network = types.SimpleNamespace()  # type: ignore[attr-defined]
        sb_stub = types.ModuleType("seleniumbase")
        sb_stub.SB = object  # type: ignore[attr-defined]
        prev_mycdp = sys.modules.get("mycdp")
        prev_sb = sys.modules.get("seleniumbase")
        sys.modules["mycdp"] = mycdp_stub
        sys.modules["seleniumbase"] = sb_stub
        try:
            sb_path = Path(ADAPTERS_DIR) / "seleniumbase" / "app.py"
            sb_spec = importlib.util.spec_from_file_location("_test_seleniumbase_app", sb_path)
            assert sb_spec is not None and sb_spec.loader is not None
            sb_mod = importlib.util.module_from_spec(sb_spec)
            sb_spec.loader.exec_module(sb_mod)

            sb_loop = asyncio.new_event_loop()
            try:
                sb_state = {"stage": "pre", "shot_calls": 0}
                sb_cap = {"status": 403, "headers": {"cf-mitigated": "challenge"}, "url": "https://example.com/sb-pre", "nav_seq": 1}

                class FakeSBPage:
                    async def evaluate(self, _expr: str) -> str:
                        if sb_state["stage"] == "pre":
                            return json.dumps({
                                "html": "<html><body><div style='display:none'>hidden</div></body></html>",
                                "innerText": "",
                                "title": "Pre SB",
                                "url": "https://example.com/sb-pre",
                            })
                        return json.dumps({
                            "html": "<html><body><h1>Post SB</h1></body></html>",
                            "innerText": "Post SB",
                            "title": "Post SB",
                            "url": "https://example.com/sb-post",
                        })

                    async def send(self, _cmd: object) -> str:
                        sb_state["shot_calls"] += 1
                        if sb_state["shot_calls"] == 1:
                            sb_state["stage"] = "post"
                            sb_cap["status"] = 200
                            sb_cap["headers"] = {"content-type": "text/html", "server": "sb-origin"}
                            sb_cap["url"] = "https://example.com/sb-post"
                            sb_cap["nav_seq"] = 2
                            raise RuntimeError("execution context was destroyed while page is navigating")
                        return base64.b64encode(b"SB_POST_PNG").decode("ascii")

                fake_sb = types.SimpleNamespace(
                    cdp=types.SimpleNamespace(
                        loop=sb_loop,
                        page=FakeSBPage(),
                        sleep=lambda _s: None,
                    )
                )
                sb_dl = time.monotonic() + 5.0
                sb_pre = sb_mod._read_sb_snapshot(fake_sb, sb_cap, sb_dl)
                self.assertEqual(sb_pre["status"], 403)
                self.assertEqual(sb_pre["inner_text"], "")
                sb_shot, sb_post = sb_mod._capture_sb_screenshot_and_sync(
                    fake_sb,
                    ScrapeRequest(url="https://example.com/sb-pre", timeout_ms=5000, capture_screenshot=True),
                    sb_cap,
                    sb_pre,
                    sb_dl,
                )
                self.assertEqual(sb_state["shot_calls"], 2)
                self.assertEqual(sb_shot, b"SB_POST_PNG")
                self.assertEqual(sb_post["status"], 200)
                self.assertEqual(sb_post["inner_text"], "Post SB")
                self.assertEqual(sb_post["url"], "https://example.com/sb-post")
            finally:
                sb_loop.close()
        finally:
            if prev_mycdp is None:
                sys.modules.pop("mycdp", None)
            else:
                sys.modules["mycdp"] = prev_mycdp
            if prev_sb is None:
                sys.modules.pop("seleniumbase", None)
            else:
                sys.modules["seleniumbase"] = prev_sb

        # 5. crawl4ai: before_return_html hook snapshots rendered innerText + status/headers consistently.
        c4a_stub = types.ModuleType("crawl4ai")

        class FakeCrawl4AIResult:
            def __init__(self) -> None:
                self.success = True
                self.status_code = 200
                self.response_headers = {"content-type": "text/html"}
                self.html = "<html><body><div style='display:none'>Hidden</div><p>Crawl4AI Body</p></body></html>"
                self.metadata = {"title": "Crawl4AI Page"}
                self.redirected_url = "https://example.com/c4a"
                self.url = "https://example.com/c4a"
                self.screenshot = base64.b64encode(b"C4A_PNG").decode("ascii")

        class FakeCrawl4AIStrategy:
            def __init__(self) -> None:
                self.hooks: dict[str, object] = {}

            def set_hook(self, name: str, fn: object) -> None:
                self.hooks[name] = fn

        class FakeAsyncWebCrawler:
            def __init__(self, config: object = None) -> None:
                self.crawler_strategy = FakeCrawl4AIStrategy()

            async def start(self) -> None:
                return

            async def close(self) -> None:
                return

            async def arun(self, url: str, config: object = None) -> FakeCrawl4AIResult:
                main_frame = object()
                listeners: list[object] = []

                class FakeC4APage:
                    def __init__(self) -> None:
                        self.main_frame = main_frame
                        self.url = "https://example.com/c4a"
                        self.stage = "after_goto"

                    def on(self, ev: str, fn: object) -> None:
                        if ev == "response":
                            listeners.append(fn)

                    async def wait_for_load_state(self, _s: str, timeout: int = 1000) -> None:
                        return

                    async def wait_for_timeout(self, _ms: int) -> None:
                        self.stage = "settled"

                    async def evaluate(self, _expr: str) -> dict[str, object]:
                        if self.stage == "after_goto":
                            return {
                                "html": "<html><head><title>Check</title></head><body><p>Verifying the device</p></body></html>",
                                "innerText": "Verifying the device",
                                "title": "Check",
                                "url": "https://example.com/c4a",
                            }
                        if self.stage == "settled":
                            return {
                                "html": "<html><body><div style='display:none'>Hidden</div><p>Initial hydrated text that passes challenge settle cleanly.</p></body></html>",
                                "innerText": "Initial hydrated text that passes challenge settle cleanly.",
                                "title": "Settled",
                                "url": "https://example.com/c4a",
                            }
                        return {
                            "html": "<html><body><div style='display:none'>Hidden</div><p>Crawl4AI Final Rendered Body</p></body></html>",
                            "innerText": "Crawl4AI Final Rendered Body",
                            "title": "Crawl4AI Page",
                            "url": "https://example.com/c4a",
                        }

                page = FakeC4APage()
                await self.crawler_strategy.hooks["before_goto"](page, None, url)  # type: ignore[operator]
                resp = types.SimpleNamespace(
                    status=200,
                    headers={"content-type": "text/html; charset=utf-8", "server": "c4a-origin"},
                    url="https://example.com/c4a",
                    frame=main_frame,
                    request=types.SimpleNamespace(is_navigation_request=lambda: True),
                )
                for fn in listeners:
                    fn(resp)  # type: ignore[operator]
                await self.crawler_strategy.hooks["after_goto"](page, None, url, resp)  # type: ignore[operator]
                page.stage = "return"
                await self.crawler_strategy.hooks["before_return_html"](page, None)  # type: ignore[operator]
                return FakeCrawl4AIResult()

        c4a_stub.AsyncWebCrawler = FakeAsyncWebCrawler  # type: ignore[attr-defined]
        c4a_stub.BrowserConfig = lambda **kw: kw  # type: ignore[attr-defined]
        c4a_stub.CacheMode = types.SimpleNamespace(BYPASS="bypass")  # type: ignore[attr-defined]
        c4a_stub.CrawlerRunConfig = lambda **kw: kw  # type: ignore[attr-defined]
        prev_c4a = sys.modules.get("crawl4ai")
        sys.modules["crawl4ai"] = c4a_stub
        try:
            c4a_path = Path(ADAPTERS_DIR) / "crawl4ai" / "app.py"
            c4a_spec = importlib.util.spec_from_file_location("_test_crawl4ai_app", c4a_path)
            assert c4a_spec is not None and c4a_spec.loader is not None
            c4a_mod = importlib.util.module_from_spec(c4a_spec)
            c4a_spec.loader.exec_module(c4a_mod)

            c4a_res = asyncio.run(
                c4a_mod._scrape_async(
                    ScrapeRequest(url="https://example.com/c4a", timeout_ms=5000, capture_screenshot=True)
                )
            )
            self.assertEqual(c4a_res.http_status, 200)
            self.assertEqual(c4a_res.title, "Crawl4AI Page")
            self.assertEqual(c4a_res.visible_text_sample, "Crawl4AI Final Rendered Body")
            self.assertTrue(c4a_res.visible_text_is_rendered)
            self.assertEqual(c4a_res.screenshot_bytes, b"C4A_PNG")
            self.assertEqual(c4a_res.headers_subset.get("server"), "c4a-origin")

            # Model Crawl4AI's real execution order: before_return_html -> navigation/tracker
            # advance during take_screenshot -> post-navigation screenshot. Must NOT return a
            # mismatched pair of pre-navigation metadata with post-navigation screenshot.
            class DriftingCrawl4AIResult:
                def __init__(self) -> None:
                    self.success = True
                    self.status_code = 403
                    self.response_headers = {"cf-mitigated": "challenge", "content-type": "text/html"}
                    self.html = "<html><head><title>Challenge A</title></head><body>Checking...</body></html>"
                    self.metadata = {"title": "Challenge A"}
                    self.redirected_url = "https://example.com/c4a-page-b"
                    self.url = "https://example.com/c4a-page-b"
                    self.screenshot = base64.b64encode(b"PAGE_B_SHOT_PNG").decode("ascii")

            class DriftingAsyncWebCrawler(FakeAsyncWebCrawler):
                async def arun(self, url: str, config: object = None) -> DriftingCrawl4AIResult:  # type: ignore[override]
                    main_frame = object()
                    listeners: list[object] = []

                    class DriftingC4APage:
                        def __init__(self) -> None:
                            self.main_frame = main_frame
                            self.url = "https://example.com/c4a-page-a"

                        def on(self, ev: str, fn: object) -> None:
                            if ev == "response":
                                listeners.append(fn)

                        async def wait_for_load_state(self, _s: str, timeout: int = 1000) -> None:
                            return

                        async def wait_for_timeout(self, _ms: int) -> None:
                            return

                        async def evaluate(self, _expr: str) -> dict[str, object]:
                            return {
                                "html": "<html><head><title>Page A</title></head><body><p>Page A Rendered Body With Enough Text To Pass Challenge Settle</p></body></html>",
                                "innerText": "Page A Rendered Body With Enough Text To Pass Challenge Settle",
                                "title": "Page A",
                                "url": "https://example.com/c4a-page-a",
                            }

                    page = DriftingC4APage()
                    await self.crawler_strategy.hooks["before_goto"](page, None, url)  # type: ignore[operator]
                    resp_a = types.SimpleNamespace(
                        status=403,
                        headers={"cf-mitigated": "challenge", "content-type": "text/html"},
                        url="https://example.com/c4a-page-a",
                        frame=main_frame,
                        request=types.SimpleNamespace(is_navigation_request=lambda: True),
                    )
                    for fn in listeners:
                        fn(resp_a)  # type: ignore[operator]
                    await self.crawler_strategy.hooks["before_return_html"](page, None)  # type: ignore[operator]
                    # Navigation fires AFTER before_return_html while take_screenshot runs!
                    page.url = "https://example.com/c4a-page-b"
                    resp_b = types.SimpleNamespace(
                        status=200,
                        headers={"content-type": "text/html", "server": "origin-b"},
                        url="https://example.com/c4a-page-b",
                        frame=main_frame,
                        request=types.SimpleNamespace(is_navigation_request=lambda: True),
                    )
                    for fn in listeners:
                        fn(resp_b)  # type: ignore[operator]
                    return DriftingCrawl4AIResult()

            c4a_mod.AsyncWebCrawler = DriftingAsyncWebCrawler  # type: ignore[attr-defined]
            drifted_res = asyncio.run(
                c4a_mod._scrape_async(
                    ScrapeRequest(url="https://example.com/c4a-page-a", timeout_ms=5000, capture_screenshot=True)
                )
            )
            self.assertEqual(drifted_res.http_status, 403)
            self.assertEqual(drifted_res.final_url, "https://example.com/c4a-page-a")
            self.assertEqual(drifted_res.title, "Page A")
            self.assertIsNone(drifted_res.screenshot_bytes)
        finally:
            if prev_c4a is None:
                sys.modules.pop("crawl4ai", None)
            else:
                sys.modules["crawl4ai"] = prev_c4a

    def test_drifted_screenshot_dropped_when_post_refresh_fails_expires_or_crosses_nav(self) -> None:
        import asyncio
        from _shared.py_runtime import (
            navigate_and_capture_playwright_async,
            navigate_and_capture_playwright_sync,
        )

        class FakeFrame:
            pass

        class FakeRequest:
            def is_navigation_request(self) -> bool:
                return True

        class FakeResponse:
            def __init__(self, status: int, headers: dict[str, str], url: str, frame: object) -> None:
                self.status = status
                self.headers = headers
                self.url = url
                self.frame = frame
                self.request = FakeRequest()

        # 1. Sync & Async Playwright: Page A returns 403, navigation retry captures Page B's
        #    screenshot, post-screenshot DOM read fails -> screenshot MUST be None.
        class FailingPostReadSyncPage:
            def __init__(self, mode: str = "fail") -> None:
                self.main_frame = FakeFrame()
                self.url = "https://example.com/a"
                self._listeners: list[object] = []
                self.stage = "pageA"
                self.shot_attempts = 0
                self.post_evals = 0
                self.mode = mode

            def on(self, event: str, fn: object) -> None:
                if event == "response":
                    self._listeners.append(fn)

            def _emit(self, resp: FakeResponse) -> None:
                for fn in self._listeners:
                    fn(resp)  # type: ignore[operator]

            def goto(self, url: str, wait_until: str = "load", timeout: int = 5000) -> object:
                r = FakeResponse(403, {"cf-mitigated": "challenge", "content-type": "text/html"}, url, self.main_frame)
                self._emit(r)
                return r

            def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:
                return

            def evaluate(self, _expr: str) -> dict[str, object]:
                if self.stage == "pageA":
                    return {
                        "html": "<html><head><title>Blocked A</title></head><body>Blocked</body></html>",
                        "innerText": "Blocked",
                        "title": "Blocked A",
                        "url": "https://example.com/a",
                    }
                if self.mode == "cross_nav":
                    self.post_evals += 1
                    if self.post_evals == 1:
                        self.stage = "pageC"
                        self.url = "https://example.com/c"
                        self._emit(FakeResponse(200, {"content-type": "text/html"}, self.url, self.main_frame))
                    return {
                        "html": "<html><head><title>Page C</title></head><body>C</body></html>",
                        "innerText": "C",
                        "title": "Page C",
                        "url": "https://example.com/c",
                    }
                raise RuntimeError("post-screenshot DOM read failed")

            def content(self) -> str:
                raise RuntimeError("post-screenshot content() failed")

            def screenshot(self, **_kwargs: object) -> bytes:
                self.shot_attempts += 1
                if self.shot_attempts == 1:
                    self.stage = "pageB"
                    self.url = "https://example.com/b"
                    self._emit(FakeResponse(200, {"content-type": "text/html"}, self.url, self.main_frame))
                    raise RuntimeError("Page.screenshot: execution context was destroyed because the page is navigating")
                if self.mode == "expire":
                    time.sleep(0.32)
                return b"PAGE_B_PNG"

        for mode in ("fail", "expire", "cross_nav"):
            p = FailingPostReadSyncPage(mode=mode)
            dl = time.monotonic() + (0.35 if mode == "expire" else 5.0)
            res = navigate_and_capture_playwright_sync(
                p,
                ScrapeRequest(url="https://example.com/a", timeout_ms=5000, capture_screenshot=True),
                deadline=dl,
                max_challenge_settle_sec=0.0,
            )
            self.assertEqual(p.shot_attempts, 2, msg=f"sync mode={mode}")
            self.assertIsNone(res.screenshot_bytes, msg=f"sync mode={mode} must drop mismatched screenshot")
            if mode in ("fail", "expire"):
                self.assertEqual(res.http_status, 403, msg=f"sync mode={mode}")

        class FailingPostReadAsyncPage(FailingPostReadSyncPage):
            async def goto(self, url: str, wait_until: str = "load", timeout: int = 5000) -> object:  # type: ignore[override]
                return super().goto(url, wait_until=wait_until, timeout=timeout)

            async def wait_for_load_state(self, state: str, timeout: int = 1000) -> None:  # type: ignore[override]
                return

            async def evaluate(self, expr: str) -> dict[str, object]:  # type: ignore[override]
                return super().evaluate(expr)

            async def content(self) -> str:  # type: ignore[override]
                return super().content()

            async def screenshot(self, **kwargs: object) -> bytes:  # type: ignore[override]
                return super().screenshot(**kwargs)

        ap = FailingPostReadAsyncPage(mode="fail")
        ares = asyncio.run(
            navigate_and_capture_playwright_async(
                ap,
                ScrapeRequest(url="https://example.com/a", timeout_ms=5000, capture_screenshot=True),
                max_challenge_settle_sec=0.0,
            )
        )
        self.assertEqual(ap.shot_attempts, 2)
        self.assertEqual(ares.http_status, 403)
        self.assertIsNone(ares.screenshot_bytes)

        # 2. chrome-cdp: Page A 403 -> screenshot retry on Page B -> post DOM read fails -> shot is None.
        cdp_mod = _load_chrome_cdp_module()

        class FailingPostCDP:
            def __init__(self, mode: str = "fail") -> None:
                self.main_status = 403
                self.main_headers = {"cf-mitigated": "challenge", "content-type": "text/html"}
                self.final_url = "https://example.com/a"
                self.nav_seq = 1
                self.stage = "pageA"
                self.shot_calls = 0
                self.post_evals = 0
                self.mode = mode

            def drain_events(self, _dl: float, stop_predicate: object = None) -> None:
                return

            def call(self, method: str, params: dict | None = None, timeout_sec: float = 5.0) -> dict:
                if method == "Page.captureScreenshot":
                    self.shot_calls += 1
                    if self.shot_calls == 1:
                        self.stage = "pageB"
                        self.main_status = 200
                        self.main_headers = {"content-type": "text/html"}
                        self.final_url = "https://example.com/b"
                        self.nav_seq = 2
                        raise RuntimeError("execution context was destroyed while page is navigating")
                    return {"data": base64.b64encode(b"CDP_B_PNG").decode("ascii")}
                if method == "Runtime.evaluate":
                    if self.stage == "pageA":
                        return {
                            "result": {
                                "value": json.dumps({
                                    "html": "<html><body>403 A</body></html>",
                                    "innerText": "403 A",
                                    "title": "A",
                                    "url": "https://example.com/a",
                                })
                            }
                        }
                    if self.mode == "cross_nav":
                        self.post_evals += 1
                        if self.post_evals == 1:
                            self.stage = "pageC"
                            self.final_url = "https://example.com/c"
                            self.nav_seq = 3
                        return {
                            "result": {
                                "value": json.dumps({
                                    "html": "<html><body>C</body></html>",
                                    "innerText": "C",
                                    "title": "C",
                                    "url": "https://example.com/c",
                                })
                            }
                        }
                    raise RuntimeError("CDP Runtime.evaluate failed post-screenshot")
                return {}

        for cdp_mode in ("fail", "cross_nav"):
            f_cdp = FailingPostCDP(mode=cdp_mode)
            dl = time.monotonic() + 5.0
            pre = cdp_mod._read_cdp_snapshot(f_cdp, dl)
            shot, post = cdp_mod._capture_cdp_screenshot_and_sync(
                f_cdp,
                ScrapeRequest(url="https://example.com/a", timeout_ms=5000, capture_screenshot=True),
                pre,
                dl,
            )
            self.assertEqual(f_cdp.shot_calls, 2)
            self.assertIsNone(shot, msg=f"chrome-cdp mode={cdp_mode} must drop mismatched screenshot")
            if cdp_mode == "fail":
                self.assertEqual(post["status"], 403)

        # 3. zendriver: Page A 403 -> nav retry captures Page B shot -> post DOM fails -> shot is None.
        zd_stub = types.ModuleType("zendriver")
        zd_stub.cdp = types.SimpleNamespace()  # type: ignore[attr-defined]
        prev_zd = sys.modules.get("zendriver")
        sys.modules["zendriver"] = zd_stub
        try:
            zd_spec = importlib.util.spec_from_file_location("_test_zd_drop", Path(ADAPTERS_DIR) / "zendriver" / "app.py")
            assert zd_spec is not None and zd_spec.loader is not None
            zd_mod = importlib.util.module_from_spec(zd_spec)
            zd_spec.loader.exec_module(zd_mod)

            zd_cap = {"status": 403, "headers": {"cf-mitigated": "challenge"}, "url": "https://example.com/a", "nav_seq": 1}

            class FailingPostZDPage:
                def __init__(self) -> None:
                    self.url = "https://example.com/a"
                    self.stage = "pageA"
                    self.shots = 0

                async def evaluate(self, _expr: str) -> str:
                    if self.stage == "pageA":
                        return json.dumps({
                            "html": "<html><body>403 A</body></html>",
                            "innerText": "403 A",
                            "title": "A",
                            "url": "https://example.com/a",
                        })
                    raise RuntimeError("zd post-shot evaluate failed")

                async def get_content(self) -> str:
                    raise RuntimeError("zd post-shot get_content failed")

                async def screenshot_b64(self, format: str = "png") -> str:
                    self.shots += 1
                    if self.shots == 1:
                        self.stage = "pageB"
                        self.url = "https://example.com/b"
                        zd_cap["status"] = 200
                        zd_cap["url"] = "https://example.com/b"
                        zd_cap["nav_seq"] = 2
                        raise RuntimeError("execution context was destroyed because the page is navigating")
                    return base64.b64encode(b"ZD_B_PNG").decode("ascii")

            zp = FailingPostZDPage()
            zdl = time.monotonic() + 5.0
            zpre = asyncio.run(zd_mod._read_zendriver_snapshot(zp, zd_cap, zdl))
            zshot, zpost = asyncio.run(
                zd_mod._capture_zendriver_screenshot_and_sync(
                    zp,
                    ScrapeRequest(url="https://example.com/a", timeout_ms=5000, capture_screenshot=True),
                    zd_cap,
                    zpre,
                    zdl,
                )
            )
            self.assertEqual(zp.shots, 2)
            self.assertIsNone(zshot)
            self.assertEqual(zpost["status"], 403)
        finally:
            if prev_zd is None:
                sys.modules.pop("zendriver", None)
            else:
                sys.modules["zendriver"] = prev_zd

        # 4. seleniumbase: Page A 403 -> nav retry captures Page B shot -> post DOM fails -> shot is None.
        mycdp_stub = types.ModuleType("mycdp")
        mycdp_stub.page = types.SimpleNamespace(capture_screenshot=lambda format_="png": ("shot", format_))  # type: ignore[attr-defined]
        mycdp_stub.fetch = types.SimpleNamespace()  # type: ignore[attr-defined]
        mycdp_stub.network = types.SimpleNamespace()  # type: ignore[attr-defined]
        sb_stub = types.ModuleType("seleniumbase")
        sb_stub.SB = object  # type: ignore[attr-defined]
        prev_mycdp = sys.modules.get("mycdp")
        prev_sb = sys.modules.get("seleniumbase")
        sys.modules["mycdp"] = mycdp_stub
        sys.modules["seleniumbase"] = sb_stub
        try:
            sb_spec = importlib.util.spec_from_file_location("_test_sb_drop", Path(ADAPTERS_DIR) / "seleniumbase" / "app.py")
            assert sb_spec is not None and sb_spec.loader is not None
            sb_mod = importlib.util.module_from_spec(sb_spec)
            sb_spec.loader.exec_module(sb_mod)

            sb_loop = asyncio.new_event_loop()
            try:
                sb_cap = {"status": 403, "headers": {"cf-mitigated": "challenge"}, "url": "https://example.com/a", "nav_seq": 1}
                sb_state = {"stage": "pageA", "shots": 0}

                class FailingPostSBPage:
                    async def evaluate(self, _expr: str) -> str:
                        if sb_state["stage"] == "pageA":
                            return json.dumps({
                                "html": "<html><body>403 A</body></html>",
                                "innerText": "403 A",
                                "title": "A",
                                "url": "https://example.com/a",
                            })
                        raise RuntimeError("sb post-shot eval failed")

                    async def get_content(self) -> str:
                        raise RuntimeError("sb post-shot get_content failed")

                    async def send(self, _cmd: object) -> str:
                        sb_state["shots"] += 1
                        if sb_state["shots"] == 1:
                            sb_state["stage"] = "pageB"
                            sb_cap["status"] = 200
                            sb_cap["url"] = "https://example.com/b"
                            sb_cap["nav_seq"] = 2
                            raise RuntimeError("execution context was destroyed while page is navigating")
                        return base64.b64encode(b"SB_B_PNG").decode("ascii")

                fake_sb = types.SimpleNamespace(
                    cdp=types.SimpleNamespace(loop=sb_loop, page=FailingPostSBPage(), sleep=lambda _s: None)
                )
                sbdl = time.monotonic() + 5.0
                sbpre = sb_mod._read_sb_snapshot(fake_sb, sb_cap, sbdl)
                sbshot, sbpost = sb_mod._capture_sb_screenshot_and_sync(
                    fake_sb,
                    ScrapeRequest(url="https://example.com/a", timeout_ms=5000, capture_screenshot=True),
                    sb_cap,
                    sbpre,
                    sbdl,
                )
                self.assertEqual(sb_state["shots"], 2)
                self.assertIsNone(sbshot)
                self.assertEqual(sbpost["status"], 403)
            finally:
                sb_loop.close()
        finally:
            if prev_mycdp is None:
                sys.modules.pop("mycdp", None)
            else:
                sys.modules["mycdp"] = prev_mycdp
            if prev_sb is None:
                sys.modules.pop("seleniumbase", None)
            else:
                sys.modules["seleniumbase"] = prev_sb

        # 5. botasaurus: Page A 403 -> nav retry captures Page B shot -> post DOM fails -> shot is None.
        bota_stub = types.ModuleType("botasaurus_driver")
        bota_stub.Driver = object  # type: ignore[attr-defined]
        prev_bota = sys.modules.get("botasaurus_driver")
        sys.modules["botasaurus_driver"] = bota_stub
        try:
            bota_spec = importlib.util.spec_from_file_location("_test_bota_drop", Path(ADAPTERS_DIR) / "botasaurus" / "app.py")
            assert bota_spec is not None and bota_spec.loader is not None
            bota_mod = importlib.util.module_from_spec(bota_spec)
            bota_spec.loader.exec_module(bota_mod)

            bota_cap = {"status": 403, "headers": {"cf-mitigated": "challenge"}, "url": "https://example.com/a", "nav_seq": 1}

            class FailingPostBotaDriver:
                def __init__(self) -> None:
                    self.current_url = "https://example.com/a"
                    self.stage = "pageA"
                    self.shots = 0

                @property
                def page_html(self) -> str:
                    raise RuntimeError("bota post-shot page_html failed")

                def run_js(self, _script: str) -> str:
                    if self.stage == "pageA":
                        return json.dumps({
                            "html": "<html><body>403 A</body></html>",
                            "innerText": "403 A",
                            "title": "A",
                            "url": "https://example.com/a",
                        })
                    raise RuntimeError("bota post-shot run_js failed")

                def save_screenshot(self, path: str) -> None:
                    self.shots += 1
                    if self.shots == 1:
                        self.stage = "pageB"
                        self.current_url = "https://example.com/b"
                        bota_cap["status"] = 200
                        bota_cap["url"] = "https://example.com/b"
                        bota_cap["nav_seq"] = 2
                        raise RuntimeError("execution context was destroyed while page is navigating")
                    with open(path, "wb") as fh:
                        fh.write(b"BOTA_B_PNG")

            bd = FailingPostBotaDriver()
            bdl = time.monotonic() + 5.0
            bpre = bota_mod._read_botasaurus_snapshot(bd, bota_cap, bdl)
            bshot, bpost = bota_mod._capture_botasaurus_screenshot_and_sync(
                bd,
                ScrapeRequest(url="https://example.com/a", timeout_ms=5000, capture_screenshot=True),
                bota_cap,
                bpre,
                bdl,
            )
            self.assertEqual(bd.shots, 2)
            self.assertIsNone(bshot)
            self.assertEqual(bpost["status"], 403)
        finally:
            if prev_bota is None:
                sys.modules.pop("botasaurus_driver", None)
            else:
                sys.modules["botasaurus_driver"] = prev_bota

    def test_deadline_enforcement_across_sync_playwright_scrapling_botasaurus_cdp_zendriver(self) -> None:
        import asyncio
        from _shared.py_runtime import read_rendered_snapshot_sync

        # 1. read_rendered_snapshot_sync must skip evaluate/content/title when deadline is expired.
        class CountingSyncPage:
            def __init__(self) -> None:
                self.eval_calls = 0
                self.content_calls = 0
                self.title_calls = 0
                self.url = "https://example.com/expired"

            def evaluate(self, _expr: str) -> dict[str, object]:
                self.eval_calls += 1
                return {"html": "<html>should not run</html>", "innerText": "x", "title": "X", "url": self.url}

            def content(self) -> str:
                self.content_calls += 1
                return "<html>should not run</html>"

            def title(self) -> str:
                self.title_calls += 1
                return "X"

        exp_page = CountingSyncPage()
        snap = read_rendered_snapshot_sync(
            exp_page,
            deadline=time.monotonic() + 0.01,  # below 50ms floor
            retries=2,
            fallback_html="<html><body>cached</body></html>",
            allow_content_fallback=True,
        )
        self.assertEqual(exp_page.eval_calls, 0)
        self.assertEqual(exp_page.content_calls, 0)
        self.assertEqual(exp_page.title_calls, 0)
        self.assertEqual(snap["html"], "<html><body>cached</body></html>")
        self.assertFalse(snap["has_inner_text"])

        with self.assertRaises(TimeoutError):
            read_rendered_snapshot_sync(
                exp_page,
                deadline=time.monotonic() - 0.01,
                retries=2,
                fallback_html="",
                allow_content_fallback=True,
            )
        self.assertEqual(exp_page.eval_calls, 0)
        self.assertEqual(exp_page.content_calls, 0)

        # 2. chrome-cdp: no 0.25s floor; first combined eval wrapped in try/except with fallback.
        cdp_mod = _load_chrome_cdp_module()
        seen_timeouts: list[float] = []

        class FallbackAndBudgetCDP:
            def __init__(self) -> None:
                self.main_status = 200
                self.main_headers = {"content-type": "text/html"}
                self.final_url = "https://example.com/cdp"
                self.nav_seq = 1
                self.calls = 0

            def call(self, method: str, params: dict | None = None, timeout_sec: float = 5.0) -> dict:
                seen_timeouts.append(timeout_sec)
                self.calls += 1
                expr = str((params or {}).get("expression") or "")
                if "JSON.stringify" in expr:
                    raise RuntimeError("combined eval failed")
                if "outerHTML" in expr:
                    return {"result": {"value": "<html><body>Fallback CDP HTML</body></html>"}}
                if "window.location.href" in expr:
                    return {"result": {"value": "https://example.com/cdp-fb"}}
                if "document.title" in expr:
                    return {"result": {"value": "Fallback CDP"}}
                return {}

        fb_cdp = FallbackAndBudgetCDP()
        cdp_snap = cdp_mod._read_cdp_snapshot(fb_cdp, time.monotonic() + 0.12)
        self.assertEqual(cdp_snap["html"], "<html><body>Fallback CDP HTML</body></html>")
        self.assertEqual(cdp_snap["title"], "Fallback CDP")
        self.assertFalse(cdp_snap["has_inner_text"])
        self.assertTrue(all(0.0 < t <= 0.125 for t in seen_timeouts), f"CDP overran tight budget: {seen_timeouts}")

        # Expired deadline skips all CDP calls.
        seen_timeouts.clear()
        with self.assertRaises(TimeoutError):
            cdp_mod._read_cdp_snapshot(fb_cdp, time.monotonic() - 0.01)
        self.assertEqual(seen_timeouts, [])

        # 3. zendriver: respects tight budget < 0.25s without floor and skips calls when expired.
        zd_stub = types.ModuleType("zendriver")
        zd_stub.cdp = types.SimpleNamespace()  # type: ignore[attr-defined]
        prev_zd = sys.modules.get("zendriver")
        sys.modules["zendriver"] = zd_stub
        try:
            zd_spec = importlib.util.spec_from_file_location("_test_zd_budget", Path(ADAPTERS_DIR) / "zendriver" / "app.py")
            assert zd_spec is not None and zd_spec.loader is not None
            zd_mod = importlib.util.module_from_spec(zd_spec)
            zd_spec.loader.exec_module(zd_mod)

            class SlowZDPage:
                def __init__(self) -> None:
                    self.url = "https://example.com/zd-slow"
                    self.eval_calls = 0

                async def evaluate(self, _expr: str) -> str:
                    self.eval_calls += 1
                    await asyncio.sleep(0.5)
                    return "{}"

                async def get_content(self) -> str:
                    await asyncio.sleep(0.5)
                    return ""

            slow_zd = SlowZDPage()
            t0 = time.monotonic()
            asyncio.run(zd_mod._read_zendriver_snapshot(slow_zd, {"status": 200, "headers": {}, "url": "", "nav_seq": 1}, time.monotonic() + 0.08))
            self.assertLess(time.monotonic() - t0, 0.2)

            slow_zd.eval_calls = 0
            asyncio.run(zd_mod._read_zendriver_snapshot(slow_zd, {"status": 200, "headers": {}, "url": "", "nav_seq": 1}, time.monotonic() - 0.01))
            self.assertEqual(slow_zd.eval_calls, 0)
        finally:
            if prev_zd is None:
                sys.modules.pop("zendriver", None)
            else:
                sys.modules["zendriver"] = prev_zd

        # 4. botasaurus: passes bounded timeout to run_js when supported and skips current_url/run_js when expired.
        bota_stub = types.ModuleType("botasaurus_driver")
        bota_stub.Driver = object  # type: ignore[attr-defined]
        prev_bota = sys.modules.get("botasaurus_driver")
        sys.modules["botasaurus_driver"] = bota_stub
        try:
            bota_spec = importlib.util.spec_from_file_location("_test_bota_budget", Path(ADAPTERS_DIR) / "botasaurus" / "app.py")
            assert bota_spec is not None and bota_spec.loader is not None
            bota_mod = importlib.util.module_from_spec(bota_spec)
            bota_spec.loader.exec_module(bota_mod)

            class TimeoutAwareBotaDriver:
                def __init__(self) -> None:
                    self.seen_timeouts: list[float] = []
                    self.url_reads = 0
                    self.js_calls = 0

                @property
                def current_url(self) -> str:
                    self.url_reads += 1
                    return "https://example.com/bota"

                def run_js(self, _script: str, timeout: float = 10.0) -> str:
                    self.js_calls += 1
                    self.seen_timeouts.append(timeout)
                    return json.dumps({
                        "html": "<html><body>Bota OK</body></html>",
                        "innerText": "Bota OK",
                        "title": "Bota",
                        "url": "https://example.com/bota",
                    })

            tdrv = TimeoutAwareBotaDriver()
            bcap = {"status": 200, "headers": {"content-type": "text/html"}, "url": "https://example.com/bota", "nav_seq": 1}
            bsnap = bota_mod._read_botasaurus_snapshot(tdrv, bcap, time.monotonic() + 0.4)
            self.assertEqual(bsnap["inner_text"], "Bota OK")
            self.assertEqual(len(tdrv.seen_timeouts), 1)
            self.assertGreater(tdrv.seen_timeouts[0], 0.0)
            self.assertLessEqual(tdrv.seen_timeouts[0], 0.41)

            # When deadline is expired, post-screenshot sync must NOT call driver.current_url or driver.run_js!
            tdrv.url_reads = 0
            tdrv.js_calls = 0
            shot, post = bota_mod._capture_botasaurus_screenshot_and_sync(
                tdrv,
                ScrapeRequest(url="https://example.com/bota", timeout_ms=5000, capture_screenshot=False),
                bcap,
                bsnap,
                time.monotonic() + 0.05,
            )
            self.assertIsNone(shot)
            self.assertEqual(tdrv.url_reads, 0)
            self.assertEqual(tdrv.js_calls, 0)
            self.assertEqual(post["inner_text"], "Bota OK")
        finally:
            if prev_bota is None:
                sys.modules.pop("botasaurus_driver", None)
            else:
                sys.modules["botasaurus_driver"] = prev_bota

        # 5. scrapling: DCL handler skips read_rendered_snapshot_sync when remaining budget <= 0.15s.
        scrapling_eval_calls = {"n": 0}

        class ExpiredDCLPage:
            def __init__(self) -> None:
                self.main_frame = object()
                self.url = "https://example.com/scrapling-expired"
                self._listeners: dict[str, list[object]] = {}

            def on(self, ev: str, fn: object) -> None:
                self._listeners.setdefault(ev, []).append(fn)

            def emit(self, ev: str, *args: object) -> None:
                for fn in self._listeners.get(ev, []):
                    fn(*args)  # type: ignore[operator]

            def evaluate(self, _expr: str) -> dict[str, object]:
                scrapling_eval_calls["n"] += 1
                return {"html": "<html>late</html>", "innerText": "late", "title": "Late", "url": self.url}

        class ExpiredStealthySession:
            def __init__(self, **kwargs: object) -> None:
                self.kwargs = kwargs

            def __enter__(self) -> "ExpiredStealthySession":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def fetch(self, url: str, timeout: int = 30000) -> object:
                page = ExpiredDCLPage()
                page_setup = self.kwargs.get("page_setup")
                if callable(page_setup):
                    page_setup(page)
                # Sleep past the 0.15s DCL safety floor (req timeout_ms=200 -> 0.2s total).
                time.sleep(0.08)
                page.emit("domcontentloaded")
                raise TimeoutError(f"Page.goto: Timeout {timeout}ms exceeded.")

        fake_scrapling = types.ModuleType("scrapling")
        fake_fetchers = types.ModuleType("scrapling.fetchers")
        fake_fetchers.StealthySession = ExpiredStealthySession  # type: ignore[attr-defined]
        prev_scrapling = sys.modules.get("scrapling")
        prev_fetchers = sys.modules.get("scrapling.fetchers")
        sys.modules["scrapling"] = fake_scrapling
        sys.modules["scrapling.fetchers"] = fake_fetchers
        try:
            sc_spec = importlib.util.spec_from_file_location("_test_scrapling_budget", Path(ADAPTERS_DIR) / "scrapling" / "app.py")
            assert sc_spec is not None and sc_spec.loader is not None
            sc_mod = importlib.util.module_from_spec(sc_spec)
            sc_spec.loader.exec_module(sc_mod)

            with self.assertRaises(TimeoutError):
                sc_mod._scrape_in_worker(ScrapeRequest(url="https://example.com/scrapling-expired", timeout_ms=200))
            self.assertEqual(scrapling_eval_calls["n"], 0)
        finally:
            if prev_scrapling is None:
                sys.modules.pop("scrapling", None)
            else:
                sys.modules["scrapling"] = prev_scrapling
            if prev_fetchers is None:
                sys.modules.pop("scrapling.fetchers", None)
            else:
                sys.modules["scrapling.fetchers"] = prev_fetchers

    def test_mid_screenshot_nav_and_spa_route_change_drop_screenshot(self) -> None:
        from _shared.py_runtime import navigate_and_capture_playwright_sync, read_rendered_snapshot_sync

        # 1. Sync Playwright: same-document SPA route change during post-screenshot read drops screenshot.
        main_frame = object()

        class SPARouteChangeSyncPage:
            def __init__(self) -> None:
                self._listeners: list[Any] = []
                self._url = "https://example.com/step1"
                self._evals = 0

            def main_frame(self) -> object:
                return main_frame

            @property
            def url(self) -> str:
                return self._url

            def on(self, event: str, fn: Any) -> None:
                if event == "response":
                    self._listeners.append(fn)

            def goto(self, url: str, **_kwargs: Any) -> Any:
                resp = types.SimpleNamespace(
                    status=200,
                    headers={"content-type": "text/html"},
                    url=url,
                    frame=main_frame,
                    request=types.SimpleNamespace(is_navigation_request=lambda: True),
                )
                for fn in self._listeners:
                    fn(resp)
                return resp

            def wait_for_load_state(self, *_args: Any, **_kwargs: Any) -> None:
                return None

            def evaluate(self, _expr: str) -> dict[str, str]:
                self._evals += 1
                if self._evals >= 2:
                    self._url = "https://example.com/step2"
                    return {
                        "html": "<html><head><title>Step 2</title></head><body>Step 2</body></html>",
                        "innerText": "Step 2",
                        "title": "Step 2",
                        "url": "https://example.com/step2",
                    }
                return {
                    "html": "<html><head><title>Step 1</title></head><body>Step 1</body></html>",
                    "innerText": "Step 1",
                    "title": "Step 1",
                    "url": "https://example.com/step1",
                }

            def screenshot(self, **_kwargs: Any) -> bytes:
                return b"STEP1_PNG"

        res_spa = navigate_and_capture_playwright_sync(
            SPARouteChangeSyncPage(),
            ScrapeRequest(url="https://example.com/step1", timeout_ms=8000, capture_screenshot=True),
            max_challenge_settle_sec=0.0,
        )
        self.assertIsNone(res_spa.screenshot_bytes)
        self.assertEqual(res_spa.final_url, "https://example.com/step2")

        # 2. Sync Playwright: 60ms remaining budget skips unbounded page.evaluate().
        eval_count = {"n": 0}

        class SlowEvalPage:
            url = "https://example.com/slow"

            def evaluate(self, _expr: str) -> dict[str, str]:
                eval_count["n"] += 1
                time.sleep(0.2)
                return {"html": "<html></html>", "innerText": "slow", "title": "", "url": self.url}

        snap = read_rendered_snapshot_sync(
            SlowEvalPage(),
            deadline=time.monotonic() + 0.06,
            retries=1,
            allow_content_fallback=False,
        )
        self.assertEqual(eval_count["n"], 0)
        self.assertFalse(snap["from_eval"])

        # 3. Botasaurus prefers bounded run_js(timeout=...) over unbounded run_cdp_command.
        bota_stub = types.ModuleType("botasaurus_driver")
        bota_stub.Driver = object  # type: ignore[attr-defined]
        prev_bota = sys.modules.get("botasaurus_driver")
        sys.modules["botasaurus_driver"] = bota_stub
        try:
            bota_spec = importlib.util.spec_from_file_location("_test_bota_pref", Path(ADAPTERS_DIR) / "botasaurus" / "app.py")
            assert bota_spec is not None and bota_spec.loader is not None
            bota_mod = importlib.util.module_from_spec(bota_spec)
            bota_spec.loader.exec_module(bota_mod)

            seen = {"cdp": 0, "js_timeout": None}

            class DualBotaDriver:
                def run_cdp_command(self, _cmd: object) -> object:
                    seen["cdp"] += 1
                    return None

                def run_js(self, _script: str, timeout: float | None = None) -> dict[str, str]:
                    seen["js_timeout"] = timeout
                    return {"html": "<html>ok</html>", "innerText": "ok", "title": "OK", "url": "https://example.com"}

            res_eval = bota_mod._eval_botasaurus_snapshot_js(DualBotaDriver(), 1.2)
            self.assertEqual(seen["cdp"], 0)
            self.assertIsNotNone(seen["js_timeout"])
            self.assertAlmostEqual(float(seen["js_timeout"]), 1.2, places=2)
            self.assertEqual(res_eval["innerText"], "ok")
        finally:
            if prev_bota is None:
                sys.modules.pop("botasaurus_driver", None)
            else:
                sys.modules["botasaurus_driver"] = prev_bota

    def test_playwright_screenshot_disables_animations_and_crawl4ai_reserves_page_timeout(self) -> None:
        import asyncio
        from _shared.py_runtime import (
            ScrapeRequest,
            navigate_and_capture_playwright_async,
            navigate_and_capture_playwright_sync,
        )

        # 1. Sync & async Playwright screenshot capture disable animations so tight deadlines don't stall on spinners.
        seen_sync_kwargs: dict[str, Any] = {}
        seen_async_kwargs: dict[str, Any] = {}

        class Resp:
            status = 200
            url = "https://example.com"
            headers = {"content-type": "text/html"}

            class request:
                resource_type = "document"
                frame = None

        class SyncPage:
            url = "https://example.com"

            def __init__(self) -> None:
                self.main_frame = object()
                self._listeners: list[Any] = []

            def on(self, ev: str, fn: Any) -> None:
                if ev == "response":
                    self._listeners.append(fn)

            def goto(self, _u: str, **_kw: Any) -> Any:
                r = Resp()
                r.request.frame = self.main_frame  # type: ignore[assignment]
                for fn in self._listeners:
                    fn(r)
                return r

            def wait_for_load_state(self, *_a: Any, **_kw: Any) -> None:
                return None

            def evaluate(self, _js: str) -> dict[str, str]:
                return {"html": "<html><body>Hello</body></html>", "innerText": "Hello", "title": "Hi", "url": self.url}

            def screenshot(self, **kwargs: Any) -> bytes:
                seen_sync_kwargs.update(kwargs)
                return b"SYNC_PNG"

        res_sync = navigate_and_capture_playwright_sync(
            SyncPage(),
            ScrapeRequest(url="https://example.com", timeout_ms=8000, capture_screenshot=True),
            max_challenge_settle_sec=0.0,
        )
        self.assertEqual(res_sync.screenshot_bytes, b"SYNC_PNG")
        self.assertNotEqual(seen_sync_kwargs.get("animations"), "disabled")

        class AsyncPage:
            url = "https://example.com"

            def __init__(self) -> None:
                self.main_frame = object()
                self._listeners: list[Any] = []

            def on(self, ev: str, fn: Any) -> None:
                if ev == "response":
                    self._listeners.append(fn)

            async def goto(self, _u: str, **_kw: Any) -> Any:
                r = Resp()
                r.request.frame = self.main_frame  # type: ignore[assignment]
                for fn in self._listeners:
                    fn(r)
                return r

            async def wait_for_load_state(self, *_a: Any, **_kw: Any) -> None:
                return None

            async def evaluate(self, _js: str) -> dict[str, str]:
                return {"html": "<html><body>Hello</body></html>", "innerText": "Hello", "title": "Hi", "url": self.url}

            async def screenshot(self, **kwargs: Any) -> bytes:
                seen_async_kwargs.update(kwargs)
                return b"ASYNC_PNG"

        res_async = asyncio.run(
            navigate_and_capture_playwright_async(
                AsyncPage(),
                ScrapeRequest(url="https://example.com", timeout_ms=8000, capture_screenshot=True),
                max_challenge_settle_sec=0.0,
            )
        )
        self.assertEqual(res_async.screenshot_bytes, b"ASYNC_PNG")
        self.assertNotEqual(seen_async_kwargs.get("animations"), "disabled")

        # 2. Crawl4AI uses domcontentloaded + bounded post-goto load wait, honors subsecond timeouts,
        # and computes page_timeout after browser startup.
        captured_run_cfgs: list[dict[str, Any]] = []
        c4_stub = types.ModuleType("crawl4ai")
        c4_behavior = {"start_delay_sec": 0.0, "fail_load_wait": False, "stall_screenshot": False}
        seen_load_waits: list[tuple[str, Any]] = []
        seen_c4_shot_kwargs: dict[str, Any] = {}

        class FakeBrowserConfig:
            def __init__(self, **kwargs: Any) -> None:
                self.kwargs = kwargs

        class FakeCacheMode:
            BYPASS = "bypass"

        class FakeCrawlerRunConfig:
            def __init__(self, **kwargs: Any) -> None:
                self.kwargs = kwargs
                captured_run_cfgs.append(dict(kwargs))

        class FakeStrategy:
            def __init__(self) -> None:
                self.hooks: dict[str, Any] = {}

            def set_hook(self, name: str, fn: Any) -> None:
                self.hooks[name] = fn

        class FakeCrawlPage:
            url = "https://example.com"

            def __init__(self) -> None:
                self.main_frame = object()
                self._listeners: list[Any] = []

            def on(self, ev: str, fn: Any) -> None:
                if ev == "response":
                    self._listeners.append(fn)

            async def wait_for_load_state(self, state_name: str, timeout: Any = None) -> None:
                seen_load_waits.append((state_name, timeout))
                if state_name == "load" and c4_behavior["fail_load_wait"]:
                    raise TimeoutError("load event delayed past capture reserve")

            async def evaluate(self, _js: str) -> dict[str, str]:
                return {
                    "html": "<html><head><title>Crawl4AI</title></head><body>Hello Crawl4AI</body></html>",
                    "innerText": "Hello Crawl4AI",
                    "title": "Crawl4AI",
                    "url": self.url,
                }

            async def screenshot(self, **kwargs: Any) -> bytes:
                seen_c4_shot_kwargs.clear()
                seen_c4_shot_kwargs.update(kwargs)
                if c4_behavior["stall_screenshot"]:
                    await asyncio.sleep(5.0)
                return b"C4_HOOK_PNG"

        class FakeResult:
            success = True
            status_code = 200
            html = "<html><head><title>Crawl4AI</title></head><body>Hello Crawl4AI</body></html>"
            metadata = {"title": "Crawl4AI"}
            url = "https://example.com"
            redirected_url = "https://example.com"
            response_headers = {"content-type": "text/html"}
            screenshot = base64.b64encode(b"C4_PNG").decode("ascii")

        class FakeAsyncWebCrawler:
            def __init__(self, config: Any = None) -> None:
                self.crawler_strategy = FakeStrategy()

            async def start(self) -> None:
                delay = float(c4_behavior["start_delay_sec"])
                if delay > 0:
                    await asyncio.sleep(delay)

            async def arun(self, url: str, config: Any = None) -> Any:
                page = FakeCrawlPage()
                if "before_goto" in self.crawler_strategy.hooks:
                    await self.crawler_strategy.hooks["before_goto"](page, None, url)
                r = Resp()
                r.request.frame = page.main_frame  # type: ignore[assignment]
                for fn in page._listeners:
                    fn(r)
                if "after_goto" in self.crawler_strategy.hooks:
                    await self.crawler_strategy.hooks["after_goto"](page, None, url, r)
                if "before_return_html" in self.crawler_strategy.hooks:
                    await self.crawler_strategy.hooks["before_return_html"](page, None)
                return FakeResult()

            async def close(self) -> None:
                return None

        c4_stub.AsyncWebCrawler = FakeAsyncWebCrawler  # type: ignore[attr-defined]
        c4_stub.BrowserConfig = FakeBrowserConfig  # type: ignore[attr-defined]
        c4_stub.CacheMode = FakeCacheMode  # type: ignore[attr-defined]
        c4_stub.CrawlerRunConfig = FakeCrawlerRunConfig  # type: ignore[attr-defined]
        prev_c4 = sys.modules.get("crawl4ai")
        sys.modules["crawl4ai"] = c4_stub
        try:
            c4_spec = importlib.util.spec_from_file_location("_test_crawl4ai_budget", Path(ADAPTERS_DIR) / "crawl4ai" / "app.py")
            assert c4_spec is not None and c4_spec.loader is not None
            c4_mod = importlib.util.module_from_spec(c4_spec)
            c4_spec.loader.exec_module(c4_mod)

            # 2a. Ready DOM with delayed load event still succeeds & captures screenshot within budget.
            c4_behavior["start_delay_sec"] = 0.0
            c4_behavior["fail_load_wait"] = True
            seen_load_waits.clear()
            captured_run_cfgs.clear()
            res_c4 = asyncio.run(
                c4_mod._scrape_async(
                    ScrapeRequest(url="https://example.com", timeout_ms=30000, capture_screenshot=True)
                )
            )
            self.assertEqual(res_c4.error_kind, "")
            self.assertEqual(res_c4.screenshot_bytes, b"C4_HOOK_PNG")
            self.assertNotEqual(seen_c4_shot_kwargs.get("animations"), "disabled")
            self.assertEqual(captured_run_cfgs[-1].get("screenshot"), False)
            self.assertEqual(captured_run_cfgs[-1].get("wait_until"), "domcontentloaded")
            self.assertLessEqual(int(captured_run_cfgs[-1]["page_timeout"]), 26000)
            self.assertGreaterEqual(int(captured_run_cfgs[-1]["page_timeout"]), 20000)
            self.assertEqual([w[0] for w in seen_load_waits], ["load"])
            self.assertLessEqual(int(seen_load_waits[0][1]), 26000)

            # 2b. Subsecond request never inflates page_timeout above caller timeout_ms.
            c4_behavior["start_delay_sec"] = 0.0
            c4_behavior["fail_load_wait"] = False
            c4_behavior["stall_screenshot"] = False
            captured_run_cfgs.clear()
            res_sub = asyncio.run(
                c4_mod._scrape_async(
                    ScrapeRequest(url="https://example.com", timeout_ms=250, capture_screenshot=True)
                )
            )
            self.assertEqual(res_sub.error_kind, "")
            self.assertLessEqual(int(captured_run_cfgs[-1]["page_timeout"]), 250)
            self.assertEqual(captured_run_cfgs[-1]["delay_before_return_html"], 0.0)

            # 2c. Delayed browser startup reduces page_timeout from the remaining budget.
            c4_behavior["start_delay_sec"] = 0.18
            c4_behavior["fail_load_wait"] = False
            c4_behavior["stall_screenshot"] = False
            captured_run_cfgs.clear()
            res_slow_start = asyncio.run(
                c4_mod._scrape_async(
                    ScrapeRequest(url="https://example.com", timeout_ms=500, capture_screenshot=True)
                )
            )
            self.assertEqual(res_slow_start.error_kind, "")
            # With ~320ms left after startup, _compute_goto_timeout_ms yields <= ~160ms (< 200ms).
            self.assertLessEqual(int(captured_run_cfgs[-1]["page_timeout"]), 200)

            # 2d. Stalled screenshot (e.g. slow web font) bounds screenshot timeout and preserves captured DOM.
            c4_behavior["start_delay_sec"] = 0.0
            c4_behavior["fail_load_wait"] = False
            c4_behavior["stall_screenshot"] = True
            captured_run_cfgs.clear()
            res_stalled_shot = asyncio.run(
                c4_mod._scrape_async(
                    ScrapeRequest(url="https://example.com", timeout_ms=800, capture_screenshot=True)
                )
            )
            self.assertEqual(res_stalled_shot.error_kind, "")
            self.assertEqual(res_stalled_shot.http_status, 200)
            self.assertEqual(res_stalled_shot.visible_text_sample, "Hello Crawl4AI")
            self.assertIsNone(res_stalled_shot.screenshot_bytes)
        finally:
            if prev_c4 is None:
                sys.modules.pop("crawl4ai", None)
            else:
                sys.modules["crawl4ai"] = prev_c4

    def test_classify_error_kind_proxy_tunnel_and_geoip_errors(self) -> None:
        from _shared.py_runtime import classify_error_kind

        self.assertEqual(
            classify_error_kind(
                RuntimeError("Page.goto: net::ERR_TUNNEL_CONNECTION_FAILED at https://example.com")
            ),
            "proxy_error",
        )
        self.assertEqual(
            classify_error_kind(
                ConnectionError("Failed to perform, curl: (7) CONNECT tunnel failed, response 502")
            ),
            "proxy_error",
        )
        self.assertEqual(
            classify_error_kind(
                TimeoutError("GeoipError: geoip: could not resolve the proxy's region")
            ),
            "proxy_error",
        )
        self.assertEqual(
            classify_error_kind(
                TimeoutError("GeoTimezoneError: could not discover the egress IP through the proxy")
            ),
            "proxy_error",
        )
        self.assertEqual(
            classify_error_kind(
                TimeoutError("RuntimeError: GeoIP resolution timed out after 20.0s")
            ),
            "proxy_error",
        )
        self.assertEqual(
            classify_error_kind(
                RuntimeError("GeoIP resolution failed: could not discover the egress IP")
            ),
            "proxy_error",
        )
        self.assertEqual(
            classify_error_kind(
                RuntimeError("Page.goto: net::ERR_NAME_NOT_RESOLVED at https://docs.example.com/geoip-resolution")
            ),
            "network_error",
        )
        self.assertEqual(
            classify_error_kind(
                RuntimeError('DNS resolution failed for "https://docs.example.com/?q=why geoip resolution failed"')
            ),
            "network_error",
        )
        self.assertEqual(
            classify_error_kind(
                RuntimeError('DNS resolution failed for "https://docs.example.com/?q=why geoip resolution failed".')
            ),
            "network_error",
        )
        self.assertEqual(
            classify_error_kind(
                RuntimeError('DNS resolution failed for "https://docs.example.com/?q=why "geoip resolution failed""')
            ),
            "network_error",
        )
        self.assertEqual(
            classify_error_kind(
                RuntimeError('Error: "https://example.com/ failed: "ERR_TUNNEL_CONNECTION_FAILED"')
            ),
            "proxy_error",
        )
        # Unicode characters that expand in length under str.lower() (like U+0130 'İ')
        # must never cause _strip_urls to desynchronize or hang.
        from _shared.py_runtime import _detect_chrome_proxy_error_code

        self.assertEqual(
            _detect_chrome_proxy_error_code(
                "chrome-error://chromewebdata/",
                "İ" * 8 + " http://x ERR_TUNNEL_CONNECTION_FAILED",
            ),
            "ERR_TUNNEL_CONNECTION_FAILED",
        )
        # Ordinary page navigation timeouts must remain timeout, even when the call-log URL
        # contains an error code string like /ERR_TUNNEL_CONNECTION_FAILED.
        self.assertEqual(
            classify_error_kind(TimeoutError("Page.goto: Timeout 60000ms exceeded")),
            "timeout",
        )
        self.assertEqual(
            classify_error_kind(
                TimeoutError(
                    'Page.goto: Timeout 60000ms exceeded.\nCall log:\n  - navigating to "https://docs.example.com/errors/ERR_TUNNEL_CONNECTION_FAILED", waiting until "load"'
                )
            ),
            "timeout",
        )
        # Destination URL paths (including parentheses like /(draft)/) containing
        # ERR_TUNNEL/ERR_PROXY_CONNECTION_FAILED must not turn DNS errors into proxy_error.
        for path_url in (
            "https://docs.example.com/errors/ERR_TUNNEL_CONNECTION_FAILED",
            "https://docs.example.com/errors/ERR_PROXY_CONNECTION_FAILED",
            "https://docs.example.com/(draft)/ERR_PROXY_CONNECTION_FAILED",
            "https://docs.example.com/(draft)/ERR_TUNNEL_CONNECTION_FAILED",
            "https://docs.example.com/guide's/ERR_PROXY_CONNECTION_FAILED",
            'https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED"',
            'https://docs.example.com/"label":ERR_TUNNEL_CONNECTION_FAILED',
        ):
            self.assertEqual(
                classify_error_kind(
                    RuntimeError(f"Page.goto: net::ERR_NAME_NOT_RESOLVED at {path_url}")
                ),
                "network_error",
            )
        self.assertEqual(
            classify_error_kind(
                RuntimeError('ProxyError: "https://example.com/":net::ERR_TUNNEL_CONNECTION_FAILED')
            ),
            "proxy_error",
        )
        self.assertEqual(
            classify_error_kind(
                RuntimeError(
                    r'DNS resolution failed for "https://docs.example.com/?ref=\"label\":ERR_TUNNEL_CONNECTION_FAILED"'
                )
            ),
            "network_error",
        )

    def test_build_scrape_response_normalizes_chrome_error_url_without_affecting_http_pages(self) -> None:
        from _shared.py_runtime import (
            RENDERED_SNAPSHOT_CDP_JS,
            RENDERED_SNAPSHOT_PLAYWRIGHT_JS,
            ScrapeRequest,
            ScrapeResult,
            _build_scrape_response,
            read_rendered_snapshot_sync,
        )

        # Snapshot JS scripts must NOT read configurable document.documentURI from untrusted page JS.
        self.assertNotIn("document.documentURI", RENDERED_SNAPSHOT_PLAYWRIGHT_JS)
        self.assertNotIn("document.documentURI", RENDERED_SNAPSHOT_CDP_JS)

        class TrustedChromeErrorPage:
            url = "chrome-error://chromewebdata/"

            def evaluate(self, _js: str) -> dict[str, object]:
                return {
                    "html": "<html><body>ERR_TUNNEL_CONNECTION_FAILED</body></html>",
                    "innerText": "This site can't be reached ERR_TUNNEL_CONNECTION_FAILED",
                    "innerTextLen": 54,
                    "title": "dest.example.net",
                    "url": "https://dest.example.net/page",
                }

        class SpoofedEvalPage:
            url = "https://docs.example.com/chrome-errors"

            def evaluate(self, _js: str) -> dict[str, object]:
                return {
                    "html": "<html><body>ERR_TUNNEL_CONNECTION_FAILED</body></html>",
                    "innerText": "Docs about ERR_TUNNEL_CONNECTION_FAILED",
                    "innerTextLen": 39,
                    "title": "Docs",
                    "url": "chrome-error://chromewebdata/",
                }

        self.assertEqual(
            read_rendered_snapshot_sync(TrustedChromeErrorPage())["url"],
            "chrome-error://chromewebdata/",
        )
        self.assertEqual(
            read_rendered_snapshot_sync(SpoofedEvalPage())["url"],
            "https://docs.example.com/chrome-errors",
        )

        # Direct CDP adapters (obscura, chrome-cdp) also ignore spoofed chrome-error:// from JS
        # and only accept chrome-error:// from trusted cdp_url.
        from _shared.py_runtime import parse_rendered_snapshot_payload
        from obscura.app import _build_obscura_scrape_result

        parsed_spoof = parse_rendered_snapshot_payload(
            {"html": "<html></html>", "innerText": "ERR_TUNNEL_CONNECTION_FAILED", "url": "chrome-error://chromewebdata/"}
        )
        self.assertEqual(parsed_spoof["url"], "")
        obscura_res = _build_obscura_scrape_result(
            {
                "status": 200,
                "url": "  chrome-error://chromewebdata/",
                "cdp_url": "https://docs.example.com/err",
                "html": "<html><body>ERR_TUNNEL_CONNECTION_FAILED</body></html>",
                "inner_text": "ERR_TUNNEL_CONNECTION_FAILED",
                "inner_text_len": 28,
                "has_inner_text": True,
                "title": "Docs",
                "headers": {"content-type": "text/html"},
            },
            ScrapeRequest(url="https://docs.example.com/err", timeout_ms=5000),
        )
        self.assertEqual(obscura_res.final_url, "https://docs.example.com/err")
        self.assertEqual(obscura_res.http_status, 200)

        # Chrome CDP tracks trusted main-frame Page.frameNavigated chrome-error:// commits
        # and strips whitespace-prefixed evaluated chrome-error:// URLs on fallback reads.
        import importlib.util
        import pathlib
        import types

        cdp_path = pathlib.Path(__file__).resolve().parents[1] / "chrome-cdp" / "app.py"
        prev_ws = sys.modules.get("websocket")
        fake_ws = types.ModuleType("websocket")
        fake_ws.WebSocketTimeoutException = TimeoutError
        sys.modules["websocket"] = fake_ws
        try:
            spec = importlib.util.spec_from_file_location("chrome_cdp_app_r10", cdp_path)
            cdp_mod = importlib.util.module_from_spec(spec)
            assert spec and spec.loader
            spec.loader.exec_module(cdp_mod)
        finally:
            if prev_ws is None:
                sys.modules.pop("websocket", None)
            else:
                sys.modules["websocket"] = prev_ws

        class _DummyWS:
            def send(self, _data: str) -> None:
                pass

        sess = cdp_mod._CDPSession(_DummyWS())
        sess._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-1",
                    "response": {
                        "status": 200,
                        "url": "https://dest.example.net/",
                        "headers": {"content-type": "text/html; charset=utf-8"},
                    },
                },
            }
        )
        self.assertEqual(sess.main_status, 200)
        # Same-document history.pushState changes the URL while keeping loader-1.
        sess._handle_event(
            {
                "method": "Page.navigatedWithinDocument",
                "params": {"frameId": "main-1", "url": "https://dest.example.net/pushed"},
            }
        )
        sess._handle_event(
            {
                "method": "Page.frameNavigated",
                "params": {
                    "frame": {
                        "id": "main-1",
                        "loaderId": "loader-err",
                        "url": "chrome-error://chromewebdata/",
                    }
                },
            }
        )
        self.assertEqual(sess.final_url, "chrome-error://chromewebdata/")
        self.assertEqual(sess.main_status, 0)
        nav_seq_after_error = sess.nav_seq
        # BackForwardCacheRestore after chrome-error:// restores loader-1 metadata even when
        # the URL changed via history.pushState before leaving the page.
        sess._handle_event(
            {
                "method": "Page.frameNavigated",
                "params": {
                    "type": "BackForwardCacheRestore",
                    "frame": {
                        "id": "main-1",
                        "loaderId": "loader-1",
                        "url": "https://dest.example.net/pushed-step-2",
                    },
                },
            }
        )
        self.assertEqual(sess.final_url, "https://dest.example.net/pushed-step-2")
        self.assertEqual(sess.main_status, 200)
        self.assertEqual(sess.main_headers.get("content-type"), "text/html; charset=utf-8")
        self.assertGreater(sess.nav_seq, nav_seq_after_error)

        # BackForwardCacheRestore after a 403 challenge page must restore loader-1's 200
        # metadata and NEVER inherit the 403 status or headers.
        sess._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-403",
                    "response": {
                        "status": 403,
                        "url": "https://dest.example.net/challenge",
                        "headers": {"cf-mitigated": "challenge"},
                    },
                },
            }
        )
        self.assertEqual(sess.main_status, 403)
        sess._handle_event(
            {
                "method": "Page.frameNavigated",
                "params": {
                    "type": "BackForwardCacheRestore",
                    "frame": {
                        "id": "main-1",
                        "loaderId": "loader-1",
                        "url": "https://dest.example.net/pushed-step-3",
                    },
                },
            }
        )
        self.assertEqual(sess.final_url, "https://dest.example.net/pushed-step-3")
        self.assertEqual(sess.main_status, 200)
        self.assertNotIn("cf-mitigated", sess.main_headers)

        # Unseen loaderId on BackForwardCacheRestore must clear prior 403 metadata rather than
        # inheriting it.
        sess._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-403-b",
                    "response": {
                        "status": 403,
                        "url": "https://dest.example.net/challenge-2",
                        "headers": {"cf-mitigated": "challenge"},
                    },
                },
            }
        )
        sess._handle_event(
            {
                "method": "Page.frameNavigated",
                "params": {
                    "type": "BackForwardCacheRestore",
                    "frame": {
                        "id": "main-1",
                        "loaderId": "loader-unseen",
                        "url": "https://docs.example.com/restored",
                    },
                },
            }
        )
        self.assertEqual(sess.final_url, "https://docs.example.com/restored")
        self.assertEqual(sess.main_status, 0)
        self.assertEqual(sess.main_headers, {})

        # Verify Obscura CDP session mirrors loader-keyed BackForwardCacheRestore handling.
        from obscura.app import _ObscuraCDPSession

        obs = _ObscuraCDPSession(_DummyWS())
        obs._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-1",
                    "requestId": "loader-1",
                    "response": {
                        "status": 200,
                        "url": "https://dest.example.net/",
                        "headers": {"content-type": "text/html"},
                    },
                },
            }
        )
        obs._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-403",
                    "requestId": "loader-403",
                    "response": {
                        "status": 403,
                        "url": "https://dest.example.net/challenge",
                        "headers": {"cf-mitigated": "challenge"},
                    },
                },
            }
        )
        obs._handle_event(
            {
                "method": "Page.frameNavigated",
                "params": {
                    "type": "BackForwardCacheRestore",
                    "frame": {
                        "id": "main-1",
                        "loaderId": "loader-1",
                        "url": "https://dest.example.net/pushed-url",
                    },
                },
            }
        )
        self.assertEqual(obs.final_url, "https://dest.example.net/pushed-url")
        self.assertEqual(obs.main_status, 200)
        self.assertNotIn("cf-mitigated", obs.main_headers)

        # Same-URL new loader commit must clear prior 403 metadata AND advance nav_seq so
        # snapshot readers retry rather than pairing new DOM with stale 403 metadata.
        for label, s in (("chrome-cdp", cdp_mod._CDPSession(_DummyWS())), ("obscura", _ObscuraCDPSession(_DummyWS()))):
            s._handle_event(
                {
                    "method": "Network.responseReceived",
                    "params": {
                        "type": "Document",
                        "frameId": "main-1",
                        "loaderId": "loader-a",
                        "requestId": "loader-a",
                        "response": {
                            "status": 403,
                            "url": "https://dest.example.net/same",
                            "headers": {"cf-mitigated": "challenge"},
                        },
                    },
                }
            )
            seq_before = s.nav_seq
            s._handle_event(
                {
                    "method": "Page.frameNavigated",
                    "params": {
                        "frame": {
                            "id": "main-1",
                            "loaderId": "loader-b",
                            "url": "https://dest.example.net/same",
                        }
                    },
                }
            )
            self.assertEqual(s.main_status, 0, msg=label)
            self.assertEqual(s.main_headers, {}, msg=label)
            self.assertGreater(s.nav_seq, seq_before, msg=label)

            # Loader-less 403 response followed by a known uncached loader commit must also
            # clear stale 403 metadata and advance nav_seq.
            s2 = cdp_mod._CDPSession(_DummyWS()) if label == "chrome-cdp" else _ObscuraCDPSession(_DummyWS())
            s2._handle_event(
                {
                    "method": "Network.responseReceived",
                    "params": {
                        "type": "Document",
                        "frameId": "main-1",
                        "response": {
                            "status": 403,
                            "url": "https://dest.example.net/prior",
                            "headers": {"cf-mitigated": "challenge"},
                        },
                    },
                }
            )
            seq_before_2 = s2.nav_seq
            s2._handle_event(
                {
                    "method": "Page.frameNavigated",
                    "params": {
                        "frame": {
                            "id": "main-1",
                            "loaderId": "loader-next",
                            "url": "https://dest.example.net/next",
                        }
                    },
                }
            )
            self.assertEqual(s2.main_status, 0, msg=label)
            self.assertEqual(s2.main_headers, {}, msg=label)
            self.assertGreater(s2.nav_seq, seq_before_2, msg=label)

        # Shared CDP nav state + mocked Zendriver scrape: genuine Chromium proxy error page
        # (both via FrameNavigated and via browser-protocol page.url fallback) must preserve
        # chrome-error:// and normalize to retryable proxy_error, while ordinary HTTPS pages
        # mentioning ERR_TUNNEL_CONNECTION_FAILED must remain untouched HTTP 200.
        from _shared.py_runtime import (
            init_cdp_nav_state,
            record_cdp_document_response,
            record_cdp_frame_navigated,
            record_cdp_same_document_nav,
            select_cdp_final_url,
        )

        st = init_cdp_nav_state("main-1")
        record_cdp_document_response(
            st,
            status=200,
            headers={"content-type": "text/html"},
            url="https://dest.example.net/",
            loader_id="L1",
            frame_id="main-1",
        )
        record_cdp_same_document_nav(st, url="https://dest.example.net/pushed", frame_id="main-1")
        record_cdp_document_response(
            st,
            status=403,
            headers={"cf-mitigated": "challenge"},
            url="https://dest.example.net/blocked",
            loader_id="L403",
            frame_id="main-1",
        )
        record_cdp_frame_navigated(
            st,
            url="https://dest.example.net/pushed-2",
            loader_id="L1",
            frame_id="main-1",
            nav_type="BackForwardCacheRestore",
        )
        self.assertEqual(st["status"], 200)
        self.assertEqual(st["url"], "https://dest.example.net/pushed-2")
        self.assertNotIn("cf-mitigated", st["headers"])
        self.assertEqual(
            select_cdp_final_url("chrome-error://chromewebdata/", "https://dest.example.net/", "https://req.example/"),
            "chrome-error://chromewebdata/",
        )
        self.assertEqual(
            select_cdp_final_url("https://dest.example.net/", "  chrome-error://chromewebdata/", "https://req.example/"),
            "https://dest.example.net/",
        )

        # Mocked Zendriver _scrape_async verifying browser-protocol chrome-error:// forwarding.
        import asyncio as _asyncio

        zd_path = pathlib.Path(__file__).resolve().parents[1] / "zendriver" / "app.py"
        prev_zd = sys.modules.get("zendriver")
        prev_zd_cdp = sys.modules.get("zendriver.cdp")

        class _FakeResponseReceived:
            pass

        class _FakeFrameNavigated:
            pass

        class _FakeNavWithinDoc:
            pass

        fake_zd = types.ModuleType("zendriver")
        fake_cdp = types.ModuleType("zendriver.cdp")
        fake_cdp.network = types.SimpleNamespace(
            ResponseReceived=_FakeResponseReceived,
            enable=lambda: ("network.enable",),
        )
        fake_cdp.page = types.SimpleNamespace(
            FrameNavigated=_FakeFrameNavigated,
            NavigatedWithinDocument=_FakeNavWithinDoc,
            enable=lambda: ("page.enable",),
            get_frame_tree=lambda: ("page.get_frame_tree",),
            capture_screenshot=lambda **_kw: ("page.capture_screenshot",),
        )
        fake_cdp.fetch = types.SimpleNamespace(
            RequestPaused=object,
            AuthRequired=object,
            enable=lambda **_kw: ("fetch.enable",),
        )
        fake_zd.cdp = fake_cdp
        sys.modules["zendriver"] = fake_zd
        sys.modules["zendriver.cdp"] = fake_cdp
        try:
            zd_spec = importlib.util.spec_from_file_location("zendriver_app_r14", zd_path)
            zd_mod = importlib.util.module_from_spec(zd_spec)
            assert zd_spec and zd_spec.loader
            zd_spec.loader.exec_module(zd_mod)

            class _FakeZDPage:
                def __init__(self, *, target_url: str, emit_frame_nav: bool, status: int) -> None:
                    self.url = target_url
                    self.target = types.SimpleNamespace(url=target_url)
                    self._emit_frame_nav = emit_frame_nav
                    self._status = status
                    self._handlers: dict[Any, Any] = {}

                def add_handler(self, ev_cls: Any, fn: Any) -> None:
                    self._handlers[ev_cls] = fn

                async def send(self, cmd: Any) -> Any:
                    if cmd == ("page.get_frame_tree",):
                        return types.SimpleNamespace(
                            frame=types.SimpleNamespace(id_="main-1", url=self.url)
                        )
                    return None

                async def get(self, _url: str) -> None:
                    if self._status > 0 and _FakeResponseReceived in self._handlers:
                        await self._handlers[_FakeResponseReceived](
                            types.SimpleNamespace(
                                type_="Document",
                                frame_id="main-1",
                                loader_id="L1",
                                response=types.SimpleNamespace(
                                    status=self._status,
                                    url=self.url,
                                    headers={"content-type": "text/html"},
                                ),
                            )
                        )
                    if self._emit_frame_nav and _FakeFrameNavigated in self._handlers:
                        await self._handlers[_FakeFrameNavigated](
                            types.SimpleNamespace(
                                type_="Navigation",
                                frame=types.SimpleNamespace(
                                    id_="main-1",
                                    parent_id="",
                                    loader_id="L1",
                                    url=self.url,
                                ),
                            )
                        )

                async def wait_for(self, _sel: str) -> None:
                    return None

                async def evaluate(self, expr: str) -> Any:
                    if expr == "document.readyState":
                        return "complete"
                    return json.dumps(
                        {
                            "html": "<html><body>This site can't be reached ERR_TUNNEL_CONNECTION_FAILED</body></html>",
                            "inner_text": "This site can't be reached ERR_TUNNEL_CONNECTION_FAILED",
                            "inner_text_len": 56,
                            "title": "dest.example.net",
                            "url": "chrome-error://chromewebdata/",
                        }
                    )

            for emit_fn in (False, True):
                fake_page = _FakeZDPage(
                    target_url="chrome-error://chromewebdata/",
                    emit_frame_nav=emit_fn,
                    status=0,
                )

                class _FakeBrowser:
                    async def get(self, _u: str) -> Any:
                        return fake_page

                    async def stop(self) -> None:
                        return None

                async def _fake_start(**_kw: Any) -> Any:
                    return _FakeBrowser()

                fake_zd.start = _fake_start
                zd_req = ScrapeRequest(url="https://dest.example.net/listing", timeout_ms=5000, capture_screenshot=False)
                zd_res = _asyncio.run(zd_mod._scrape_async(zd_req))
                self.assertEqual(zd_res.final_url, "chrome-error://chromewebdata/", msg=f"emit={emit_fn}")
                zd_payload = _build_scrape_response(
                    zd_req,
                    zd_res,
                    timing_ms=50,
                    peak_memory_mb=10.0,
                    memory_scope="container_cgroup",
                    supports_screenshots=True,
                )
                self.assertEqual(zd_payload["error_kind"], "proxy_error", msg=f"emit={emit_fn}")
                self.assertIn("ERR_TUNNEL_CONNECTION_FAILED", zd_payload["error_message"], msg=f"emit={emit_fn}")

            # Ordinary HTTP 200 page whose evaluated URL tries to spoof chrome-error:// must NOT rewrite.
            ok_page = _FakeZDPage(
                target_url="https://docs.example.com/err",
                emit_frame_nav=True,
                status=200,
            )

            class _FakeBrowserOK:
                async def get(self, _u: str) -> Any:
                    return ok_page

                async def stop(self) -> None:
                    return None

            async def _fake_start_ok(**_kw: Any) -> Any:
                return _FakeBrowserOK()

            fake_zd.start = _fake_start_ok
            ok_req = ScrapeRequest(url="https://docs.example.com/err", timeout_ms=5000, capture_screenshot=False)
            ok_res = _asyncio.run(zd_mod._scrape_async(ok_req))
            self.assertEqual(ok_res.final_url, "https://docs.example.com/err")
            self.assertEqual(ok_res.http_status, 200)
            ok_payload = _build_scrape_response(
                ok_req,
                ok_res,
                timing_ms=50,
                peak_memory_mb=10.0,
                memory_scope="container_cgroup",
                supports_screenshots=True,
            )
            self.assertEqual(ok_payload["error_kind"], "")
            self.assertEqual(ok_payload["http_status"], 200)

            # A stalling cdp.page.enable() call must be bounded by the remaining scrape deadline
            # so Zendriver never holds the adapter's only scrape slot indefinitely.
            class _StallingPageEnable(_FakeZDPage):
                async def send(self, cmd: Any) -> Any:
                    if cmd == ("page.enable",):
                        await _asyncio.sleep(10.0)
                    return await super().send(cmd)

            stalling_page = _StallingPageEnable(
                target_url="https://docs.example.com/err",
                emit_frame_nav=False,
                status=200,
            )

            class _FakeBrowserStall:
                async def get(self, _u: str) -> Any:
                    return stalling_page

                async def stop(self) -> None:
                    return None

            async def _fake_start_stall(**_kw: Any) -> Any:
                return _FakeBrowserStall()

            fake_zd.start = _fake_start_stall
            t0_zd = time.monotonic()
            stalling_res = _asyncio.run(
                zd_mod._scrape_async(
                    ScrapeRequest(url="https://docs.example.com/err", timeout_ms=5000, capture_screenshot=False)
                )
            )
            self.assertLess(time.monotonic() - t0_zd, 3.0)
            self.assertEqual(stalling_res.http_status, 200)

            # _read_zendriver_snapshot must prioritize the DOM snapshot without spending capture
            # budget on a pre-eval Page.getFrameTree round-trip, returning both HTML and redirected
            # final URL within budget.
            class _SlowTreeAndEvalPage:
                url = "https://redirected.example.com/final"
                target = types.SimpleNamespace(url="https://redirected.example.com/final")

                def __init__(self) -> None:
                    self.tree_calls = 0

                async def send(self, _cmd: Any) -> Any:
                    self.tree_calls += 1
                    await _asyncio.sleep(0.35)
                    return types.SimpleNamespace(frame=types.SimpleNamespace(id_="main-1", url=self.url))

                async def evaluate(self, _expr: str) -> Any:
                    await _asyncio.sleep(0.35)
                    return json.dumps({"html": "<html><body>ok</body></html>", "title": "OK", "url": self.url})

                async def get_content(self) -> str:
                    return "<html><body>ok</body></html>"

            slow_page = _SlowTreeAndEvalPage()
            t0_snap = time.monotonic()
            slow_snap = _asyncio.run(
                zd_mod._read_zendriver_snapshot(
                    slow_page,
                    init_cdp_nav_state(),
                    time.monotonic() + 0.5,
                )
            )
            self.assertLess(time.monotonic() - t0_snap, 0.48)
            self.assertEqual(slow_page.tree_calls, 0)
            self.assertEqual(slow_snap["html"], "<html><body>ok</body></html>")
            self.assertEqual(
                select_cdp_final_url(slow_snap["cap_url"], slow_snap["url"], "https://origin.example.com/start"),
                "https://redirected.example.com/final",
            )

            class _RedirectFallbackPage:
                url = "https://redirected.example.com/final"
                target = types.SimpleNamespace(url="https://redirected.example.com/final")

                async def evaluate(self, _expr: str) -> Any:
                    raise RuntimeError("eval failed")

                async def get_content(self) -> str:
                    return "<html><body>redirected</body></html>"

            redir_state = init_cdp_nav_state()
            redir_state["status"] = 200
            redir_state["url"] = "https://origin.example.com/start"
            redir_snap = _asyncio.run(
                zd_mod._read_zendriver_snapshot(
                    _RedirectFallbackPage(),
                    redir_state,
                    time.monotonic() + 2.0,
                )
            )
            self.assertEqual(
                select_cdp_final_url(redir_snap["cap_url"], redir_snap["url"], "https://origin.example.com/start"),
                "https://redirected.example.com/final",
            )
        finally:
            if prev_zd is None:
                sys.modules.pop("zendriver", None)
            else:
                sys.modules["zendriver"] = prev_zd
            if prev_zd_cdp is None:
                sys.modules.pop("zendriver.cdp", None)
            else:
                sys.modules["zendriver.cdp"] = prev_zd_cdp

        # Botasaurus _read_botasaurus_snapshot must NOT block on an unbounded Page.getFrameTree
        # CDP call before taking the DOM snapshot, while still picking up in-memory _tab.target.url.
        bota_path = pathlib.Path(__file__).resolve().parents[1] / "botasaurus" / "app.py"
        prev_bota = sys.modules.get("botasaurus_driver")
        fake_bota = types.ModuleType("botasaurus_driver")
        fake_bota.Driver = object
        fake_bota.cdp = types.SimpleNamespace(
            page=types.SimpleNamespace(get_frame_tree=lambda: ("get_frame_tree",))
        )
        sys.modules["botasaurus_driver"] = fake_bota
        try:
            bota_spec = importlib.util.spec_from_file_location("botasaurus_app_r15", bota_path)
            bota_mod = importlib.util.module_from_spec(bota_spec)
            assert bota_spec and bota_spec.loader
            bota_spec.loader.exec_module(bota_mod)

            class _SlowFrameTreeDriver:
                def __init__(self, target_url: str = "") -> None:
                    self._tab = types.SimpleNamespace(target=types.SimpleNamespace(url=target_url))
                    self.cdp_calls = 0

                def run_cdp_command(self, _cmd: Any) -> Any:
                    self.cdp_calls += 1
                    time.sleep(0.55)
                    return types.SimpleNamespace(frame=types.SimpleNamespace(url="https://dest.example/"))

                def run_js(self, _script: str, timeout: float | None = None) -> str:
                    return json.dumps(
                        {
                            "html": "<html><body>Hello world</body></html>",
                            "inner_text": "Hello world",
                            "inner_text_len": 11,
                            "title": "Hello",
                            "url": "https://dest.example/",
                        }
                    )

            # Exercise BOTH an ordinary target URL (which triggered the removed fallback)
            # and a chrome-error:// target URL.
            for target_u, expected_cap in (
                ("https://dest.example/", ""),
                ("chrome-error://chromewebdata/", "chrome-error://chromewebdata/"),
            ):
                slow_drv = _SlowFrameTreeDriver(target_url=target_u)
                t0 = time.monotonic()
                bota_snap = bota_mod._read_botasaurus_snapshot(
                    slow_drv,
                    init_cdp_nav_state(),
                    time.monotonic() + 0.4,
                )
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 0.25, msg=target_u)
                self.assertEqual(slow_drv.cdp_calls, 0, msg=target_u)
                self.assertEqual(bota_snap["cap_url"], expected_cap, msg=target_u)
                self.assertEqual(bota_snap["title"], "Hello", msg=target_u)
        finally:
            if prev_bota is None:
                sys.modules.pop("botasaurus_driver", None)
            else:
                sys.modules["botasaurus_driver"] = prev_bota

        req = ScrapeRequest(url="https://dest.example.net/page", timeout_ms=5000)
        neterror_html = (
            '<html><head><title>dest.example.net</title></head>'
            '<body id="t" class="neterror">'
            '<div id="main-frame-error" class="interstitial-wrapper">'
            '<p>There is something wrong with the proxy server, or the address is incorrect.</p>'
            '<div class="error-code">ERR_PROXY_CONNECTION_FAILED</div>'
            "</div></body></html>"
        )
        payload = _build_scrape_response(
            req,
            ScrapeResult(http_status=200, final_url="chrome-error://chromewebdata/", html=neterror_html),
            timing_ms=100,
            peak_memory_mb=12.0,
            memory_scope="container_cgroup",
            supports_screenshots=False,
        )
        self.assertEqual(payload["error_kind"], "proxy_error")
        self.assertIn("ERR_PROXY_CONNECTION_FAILED", payload["error_message"])
        self.assertEqual(payload["http_status"], 0)
        self.assertEqual(payload["visible_text_sample"], "")

        # Non-proxy chrome-error:// pages (including reflected URLs containing decoded quotes
        # like /"ERR_TUNNEL_CONNECTION_FAILED") must NOT be rewritten as proxy_error.
        for non_proxy_html in (
            (
                "<html><head><title>docs.example.com</title></head>"
                "<body>This site can't be reached. The webpage at "
                "https://docs.example.com/ERR_TUNNEL_CONNECTION_FAILED might be temporarily down. "
                "ERR_ADDRESS_UNREACHABLE</body></html>"
            ),
            (
                "<html><head><title>docs.example.com</title></head>"
                "<body>This site can't be reached. The webpage at "
                'https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED" might be temporarily down. '
                '<div class="error-code">ERR_ADDRESS_UNREACHABLE</div></body></html>'
            ),
            (
                "<html><head><title>docs.example.com</title></head>"
                "<body>This site can't be reached. The webpage at "
                'https://docs.example.com/"ERR_TUNNEL_CONNECTION_FAILED" might be temporarily down. '
                "ERR_ADDRESS_UNREACHABLE</body></html>"
            ),
        ):
            non_proxy_payload = _build_scrape_response(
                ScrapeRequest(url="https://docs.example.com/%22ERR_TUNNEL_CONNECTION_FAILED%22", timeout_ms=5000),
                ScrapeResult(http_status=0, final_url="chrome-error://chromewebdata/", html=non_proxy_html),
                timing_ms=100,
                peak_memory_mb=12.0,
                memory_scope="container_cgroup",
                supports_screenshots=False,
            )
            self.assertEqual(non_proxy_payload["error_kind"], "")

        # Ordinary HTTPS HTTP-200 pages — even if they embed literal Chromium neterror markup,
        # <textarea/>, <xmp>, or <template><noscript> examples — must NEVER be rewritten.
        for decoy_html in (
            neterror_html,
            '<html><head><title>Docs</title></head><body><textarea/>' + neterror_html + "</body></html>",
            '<html><head><title>Docs</title></head><body><template><noscript></template></noscript></template>' + neterror_html + "</body></html>",
        ):
            decoy_payload = _build_scrape_response(
                req,
                ScrapeResult(http_status=200, final_url="https://docs.example.com/chrome-errors", html=decoy_html),
                timing_ms=100,
                peak_memory_mb=12.0,
                memory_scope="container_cgroup",
                supports_screenshots=False,
            )
            self.assertEqual(decoy_payload["error_kind"], "")
            self.assertEqual(decoy_payload["http_status"], 200)
            self.assertIn("ERR_PROXY_CONNECTION_FAILED", decoy_payload["visible_text_sample"])

    def test_read_rendered_snapshot_preserves_full_inner_text_len(self) -> None:
        import asyncio
        from _shared.py_runtime import read_rendered_snapshot_async, read_rendered_snapshot_sync

        long_text = "x" * 7500

        class SyncPage:
            url = "https://example.com/long"

            def evaluate(self, _js: str) -> dict[str, object]:
                return {
                    "html": "<html><title>Long</title><body>" + long_text + "</body></html>",
                    "innerText": long_text[:4000],
                    "innerTextLen": len(long_text),
                    "hasInnerText": True,
                    "title": "Long",
                    "url": self.url,
                }

        class AsyncPage:
            url = "https://example.com/long"

            async def evaluate(self, _js: str) -> dict[str, object]:
                return {
                    "html": "<html><title>Long</title><body>" + long_text + "</body></html>",
                    "innerText": long_text[:4000],
                    "innerTextLen": len(long_text),
                    "hasInnerText": True,
                    "title": "Long",
                    "url": self.url,
                }

        sync_snap = read_rendered_snapshot_sync(SyncPage(), max_text_chars=4000)
        self.assertEqual(sync_snap["inner_text_len"], 7500)
        self.assertEqual(len(sync_snap["inner_text"]), 4000)

        async_snap = asyncio.run(read_rendered_snapshot_async(AsyncPage(), max_text_chars=4000))
        self.assertEqual(async_snap["inner_text_len"], 7500)
        self.assertEqual(len(async_snap["inner_text"]), 4000)

    def test_terminate_process_group_kills_and_reaps_when_timer_thread_exhausted(self) -> None:
        import errno
        import os
        import signal
        import threading
        import time
        from unittest import mock

        from _shared import py_runtime

        class FakeProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode: int | None = None
                self.wait_calls: list[float | None] = []

            def wait(self, timeout: float | None = None) -> int:
                self.wait_calls.append(timeout)
                self.returncode = -signal.SIGKILL
                return self.returncode

            def poll(self) -> int | None:
                return self.returncode

        for start_exc in (
            RuntimeError("can't start new thread"),
            BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable"),
        ):
            proc = FakeProc(pid=424242)
            killpg_calls: list[tuple[int, int]] = []
            kill_calls: list[tuple[int, int]] = []
            tagged_scans = [[900001, 900002], [900002], []]

            def fake_iter_tagged(_tag: str, deadline: float | None = None):
                self.assertIsNotNone(deadline)
                self.assertGreater(deadline, time.monotonic())
                return iter([900001, 900002])

            def fake_find_tagged(_tag: str, deadline: float | None = None) -> list[int]:
                self.assertIsNotNone(deadline)
                return tagged_scans.pop(0) if tagged_scans else []

            with (
                mock.patch.object(threading.Timer, "start", side_effect=start_exc),
                mock.patch.object(os, "killpg", side_effect=lambda p, sig: killpg_calls.append((p, sig))),
                mock.patch.object(os, "kill", side_effect=lambda p, sig: kill_calls.append((p, sig))),
                mock.patch.object(py_runtime, "_iter_tagged_pids", side_effect=fake_iter_tagged),
                mock.patch.object(py_runtime, "_find_tagged_pids", side_effect=fake_find_tagged),
            ):
                # Pass an already-expired hard_stop to prove emergency cleanup still
                # SIGKILLs the PGID and tagged descendants and reaps the child leader.
                py_runtime._terminate_process_group(
                    proc,  # type: ignore[arg-type]
                    worker_tag="worker-pid-exhausted",
                    already_exited=False,
                    hard_stop=time.monotonic() - 0.1,
                )

            self.assertEqual(killpg_calls, [(424242, signal.SIGKILL)])
            self.assertIn((900001, signal.SIGKILL), kill_calls)
            self.assertIn((900002, signal.SIGKILL), kill_calls)
            self.assertEqual(proc.returncode, -signal.SIGKILL)
            self.assertEqual(len(proc.wait_calls), 1)
            self.assertGreaterEqual(proc.wait_calls[0] or 0.0, 0.5)

    def test_terminate_process_group_sweeps_detached_descendants_when_exited_at_expired_hard_stop(self) -> None:
        import os
        import signal
        import time
        from unittest import mock

        from _shared import py_runtime

        class ExitedProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode: int | None = None

            def wait(self, timeout: float | None = None) -> int:
                self.returncode = 0
                return 0

            def poll(self) -> int | None:
                return self.returncode

        proc = ExitedProc(pid=434343)
        killpg_calls: list[tuple[int, int]] = []
        kill_calls: list[tuple[int, int]] = []
        straggler_scans = [[910002], []]

        def fake_iter_tagged(_tag: str, deadline: float | None = None):
            self.assertIsNotNone(deadline)
            self.assertGreater(deadline, time.monotonic())
            return iter([910001])

        def fake_find_tagged(_tag: str, deadline: float | None = None) -> list[int]:
            self.assertIsNotNone(deadline)
            return straggler_scans.pop(0) if straggler_scans else []

        with (
            mock.patch.object(os, "killpg", side_effect=lambda p, sig: killpg_calls.append((p, sig))),
            mock.patch.object(os, "kill", side_effect=lambda p, sig: kill_calls.append((p, sig))),
            mock.patch.object(py_runtime, "_iter_tagged_pids", side_effect=fake_iter_tagged),
            mock.patch.object(py_runtime, "_find_tagged_pids", side_effect=fake_find_tagged),
        ):
            py_runtime._terminate_process_group(
                proc,  # type: ignore[arg-type]
                worker_tag="worker-exited-expired",
                already_exited=True,
                hard_stop=time.monotonic() - 0.1,
            )

        self.assertEqual(killpg_calls, [(434343, signal.SIGKILL)])
        self.assertIn((910001, signal.SIGKILL), kill_calls)
        self.assertIn((910002, signal.SIGKILL), kill_calls)
        self.assertEqual(proc.returncode, 0)

    def test_terminate_process_group_tracks_and_later_reaps_timed_out_leader(self) -> None:
        import os
        import signal
        import subprocess
        import time
        from unittest import mock

        from _shared import py_runtime

        class SlowExitProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode: int | None = None
                self.poll_count = 0
                self.ready_to_reap = False
                self.raise_on_next_poll = False

            def wait(self, timeout: float | None = None) -> int:
                raise subprocess.TimeoutExpired(cmd=["python3"], timeout=timeout or 0.05)

            def poll(self) -> int | None:
                self.poll_count += 1
                if self.raise_on_next_poll:
                    self.raise_on_next_poll = False
                    raise InterruptedError("interrupted waitpid")
                if self.ready_to_reap:
                    self.returncode = -signal.SIGKILL
                return self.returncode

        proc = SlowExitProc(pid=444444)
        with (
            mock.patch.object(os, "killpg"),
            mock.patch.object(py_runtime, "_iter_tagged_pids", return_value=iter([])),
            mock.patch.object(py_runtime, "_find_tagged_pids", return_value=[]),
        ):
            py_runtime._terminate_process_group(
                proc,  # type: ignore[arg-type]
                worker_tag="worker-slow-reap",
                already_exited=True,
                hard_stop=time.monotonic() + 0.1,
            )

        self.assertIn(proc, py_runtime._UNREAPED_PROCS)
        self.assertIsNone(proc.returncode)

        # A transient poll() failure must retain ownership so the next pass still reaps it.
        proc.raise_on_next_poll = True
        py_runtime._reap_pending_procs()
        self.assertIn(proc, py_runtime._UNREAPED_PROCS)
        self.assertIsNone(proc.returncode)

        proc.ready_to_reap = True
        py_runtime._reap_pending_procs()
        self.assertNotIn(proc, py_runtime._UNREAPED_PROCS)
        self.assertEqual(proc.returncode, -signal.SIGKILL)

    def test_memory_sampler_falls_back_gracefully_when_thread_start_fails(self) -> None:
        import errno
        import threading
        from unittest import mock

        from _shared.py_runtime import MemorySampler

        for start_exc in (
            RuntimeError("can't start new thread"),
            BlockingIOError(errno.EAGAIN, "Resource temporarily unavailable"),
        ):
            sampler = MemorySampler(cgroup_paths=())
            with mock.patch.object(threading.Thread, "start", side_effect=start_exc):
                sampler.start()
            self.assertIsNone(sampler._thread)
            peak_mb, scope = sampler.stop()
            self.assertGreater(peak_mb, 0.0)
            self.assertEqual(scope, "process_fallback")


if __name__ == "__main__":
    unittest.main()
