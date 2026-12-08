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


if __name__ == "__main__":
    unittest.main()
