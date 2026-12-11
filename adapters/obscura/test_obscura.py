"""Unit tests for Obscura proxy validation, canonicalization, and private-network flag gating."""

from __future__ import annotations

import unittest

from _shared.py_runtime import ScrapeRequest, _build_scrape_response, scrub_proxy_credentials
from obscura.app import (
    _MinimalWS,
    _ObscuraCDPSession,
    _build_obscura_scrape_result,
    _lookup_exit_ip_geo,
    _read_obscura_snapshot,
    build_fetch_command,
    build_serve_command,
    scrape,
    validate_proxy_url,
)


class TestObscuraProxyGating(unittest.TestCase):
    def test_malformed_proxy_authorities_fail_closed_without_raising(self) -> None:
        for bad in (
            "not-a-url",
            "ftp://proxy.example.com:8080",
            "http://proxy.example.com",
            "http://user:pass@proxy.example.com:99999",
            "http://proxy.example.com:8080/bad\nline",
            "http://user:secret@[malformed:ipv6:8080",
            "http://a@b@proxy.example.com:8080",
            "http://bad_host!name:8080",
            "http://proxy.example.com:8080/extra?x=1",
        ):
            with self.assertRaises(ValueError, msg=bad):
                validate_proxy_url(bad)
            # Shared redactor must never raise on malformed proxy URLs.
            redacted = scrub_proxy_credentials(f"failed with {bad}", bad)
            self.assertNotIn("secret", redacted)
            # Adapter scrape path must return structured proxy_error without raising.
            res = scrape(ScrapeRequest(url="https://example.com", proxy_url=bad, timeout_ms=5000))
            self.assertEqual(res.error_kind, "proxy_error")
            self.assertEqual(res.http_status, 0)

    def test_valid_proxy_is_canonically_rebuilt_with_encoded_credentials(self) -> None:
        canonical, host = validate_proxy_url("HTTP://user%20name:p%3Ass@GO-ENGINE:8081")
        self.assertEqual(canonical, "http://user%20name:p%3Ass@go-engine:8081")
        self.assertEqual(host, "go-engine")

        ipv6_url, ipv6_host = validate_proxy_url("http://u:p@[::1]:8081")
        self.assertEqual(ipv6_url, "http://u:p@[::1]:8081")
        self.assertEqual(ipv6_host, "::1")

    def test_untrusted_proxy_does_not_enable_allow_private_network(self) -> None:
        cmd = build_fetch_command(
            ScrapeRequest(
                url="https://example.com",
                proxy_url="http://u:p@127.0.0.1:8081",
                timeout_ms=5000,
            ),
            allowed_private_proxy_hosts=frozenset({"go-engine"}),
        )
        self.assertIn("--proxy", cmd)
        self.assertNotIn("--allow-private-network", cmd)

    def test_configured_egress_proxy_enables_allow_private_network(self) -> None:
        cmd = build_fetch_command(
            ScrapeRequest(
                url="https://example.com",
                proxy_url="http://u:p@go-engine:8081",
                timeout_ms=5000,
            ),
            allowed_private_proxy_hosts=frozenset({"go-engine"}),
        )
        self.assertIn("--proxy", cmd)
        self.assertIn("--allow-private-network", cmd)

    def test_direct_request_never_enables_allow_private_network(self) -> None:
        cmd = build_fetch_command(
            ScrapeRequest(url="https://example.com", proxy_url="", timeout_ms=5000),
            allowed_private_proxy_hosts=frozenset({"go-engine"}),
        )
        self.assertNotIn("--proxy", cmd)
        self.assertNotIn("--allow-private-network", cmd)

    def test_serve_command_enforces_same_private_network_gating(self) -> None:
        trusted = build_serve_command(
            ScrapeRequest(url="https://example.com", proxy_url="http://u:p@go-engine:8081", timeout_ms=5000),
            19222,
            allowed_private_proxy_hosts=frozenset({"go-engine"}),
        )
        self.assertIn("serve", trusted)
        self.assertIn("--stealth", trusted)
        self.assertIn("--proxy", trusted)
        self.assertIn("--allow-private-network", trusted)

        untrusted = build_serve_command(
            ScrapeRequest(url="https://example.com", proxy_url="http://u:p@127.0.0.1:8081", timeout_ms=5000),
            19222,
            allowed_private_proxy_hosts=frozenset({"go-engine"}),
        )
        self.assertIn("--proxy", untrusted)
        self.assertNotIn("--allow-private-network", untrusted)

    def test_ws_recv_json_preserves_framing_across_mid_frame_timeout(self) -> None:
        import json as _json
        import socket as _socket
        import time as _time

        payload = _json.dumps({"id": 7, "result": {"ok": True}}).encode("utf-8")
        frame = bytes([0x81, len(payload)]) + payload

        class ChunkedSocket:
            def __init__(self, chunks: list[bytes | None]) -> None:
                self._chunks = list(chunks)

            def settimeout(self, _t: float) -> None:
                pass

            def recv(self, _n: int) -> bytes:
                if not self._chunks:
                    raise _socket.timeout()
                nxt = self._chunks.pop(0)
                if nxt is None:
                    raise _socket.timeout()
                return nxt

        ws = object.__new__(_MinimalWS)
        ws._sock = ChunkedSocket([frame[:5], None])
        ws._buf = bytearray()
        ws._fragments = []

        # First call receives only 5 bytes then times out; must NOT consume partial frame header.
        with self.assertRaises(TimeoutError):
            ws.recv_json(_time.monotonic() + 0.08)

        # Deliver remaining bytes on next read; must decode the exact intact JSON frame.
        ws._sock = ChunkedSocket([frame[5:]])
        decoded = ws.recv_json(_time.monotonic() + 1.0)
        self.assertEqual(decoded, {"id": 7, "result": {"ok": True}})

    def test_cdp_session_ignores_iframe_document_response(self) -> None:
        cdp = _ObscuraCDPSession(ws=None)  # type: ignore[arg-type]
        cdp.main_frame_id = "page-1"
        cdp.main_loader_id = "loader-main-1"
        cdp._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "page-1",
                    "loaderId": "loader-main-1",
                    "requestId": "loader-main-1",
                    "response": {"status": 403, "headers": {"server": "cloudflare"}, "url": "https://example.com/"},
                },
            }
        )
        # Upstream Obscura v0.2.8 emits iframe Document events with the same frameId
        # ("page-1") but a distinct loaderId/requestId; must NOT overwrite main status.
        cdp._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "page-1",
                    "loaderId": "loader-iframe-99",
                    "requestId": "req-iframe-99",
                    "response": {"status": 200, "headers": {"server": "iframe"}, "url": "https://cdn.example.com/ad"},
                },
            }
        )
        self.assertEqual(cdp.main_status, 403)
        self.assertEqual(cdp.main_headers, {"server": "cloudflare"})

    def test_read_obscura_snapshot_captures_rendered_inner_text_and_falls_back(self) -> None:
        import json as _json
        import time as _time

        class FakeObscuraCDP:
            def __init__(self, fail_atomic: bool = False) -> None:
                self.main_status = 200
                self.main_headers = {"content-type": "text/html"}
                self.final_url = "https://example.com/page"
                self.nav_seq = 1
                self.fail_atomic = fail_atomic

            def call(self, method: str, params: dict | None = None, *, deadline: float) -> dict:
                assert method == "Runtime.evaluate"
                expr = str((params or {}).get("expression") or "")
                if "JSON.stringify" in expr:
                    if self.fail_atomic:
                        raise RuntimeError("atomic eval unsupported")
                    return {
                        "result": {
                            "value": _json.dumps(
                                {
                                    "html": "<html><body><div style='display:none'>Hidden</div><p>Rendered Obscura Text</p></body></html>",
                                    "innerText": "Rendered Obscura Text",
                                    "title": "Obscura Title",
                                    "url": "https://example.com/page",
                                }
                            )
                        }
                    }
                if "outerHTML" in expr:
                    return {"result": {"value": "<html><head><title>Fallback</title></head><body><p>HTML Body</p></body></html>"}}
                if "document.title" in expr:
                    return {"result": {"value": "Fallback"}}
                if "window.location.href" in expr:
                    return {"result": {"value": "https://example.com/fallback"}}
                return {"result": {"value": ""}}

        snap = _read_obscura_snapshot(FakeObscuraCDP(fail_atomic=False), _time.monotonic() + 5.0)
        self.assertEqual(snap["status"], 200)
        self.assertEqual(snap["title"], "Obscura Title")
        self.assertEqual(snap["inner_text"], "Rendered Obscura Text")
        self.assertTrue(snap["has_inner_text"])

        fallback_snap = _read_obscura_snapshot(FakeObscuraCDP(fail_atomic=True), _time.monotonic() + 5.0)
        self.assertEqual(fallback_snap["status"], 200)
        self.assertEqual(fallback_snap["title"], "Fallback")
        self.assertEqual(fallback_snap["url"], "https://example.com/fallback")
        self.assertFalse(fallback_snap["has_inner_text"])

    def test_obscura_preserves_authoritative_empty_inner_text_over_hidden_boilerplate(self) -> None:
        import json as _json
        import time as _time

        hidden_html = (
            '<html><head><title>Blank Shell</title></head><body>'
            '<div style="display:none">Hidden boilerplate</div></body></html>'
        )

        class EmptyInnerTextObscuraCDP:
            def __init__(self) -> None:
                self.main_status = 200
                self.main_headers = {"content-type": "text/html; charset=utf-8"}
                self.final_url = "https://example.com/empty"
                self.nav_seq = 1

            def call(self, method: str, params: dict | None = None, *, deadline: float) -> dict:
                assert method == "Runtime.evaluate"
                return {
                    "result": {
                        "value": _json.dumps(
                            {
                                "html": hidden_html,
                                "innerText": "",
                                "title": "Blank Shell",
                                "url": "https://example.com/empty",
                            }
                        )
                    }
                }

        req = ScrapeRequest(url="https://example.com/empty", timeout_ms=5000)
        snap = _read_obscura_snapshot(EmptyInnerTextObscuraCDP(), _time.monotonic() + 5.0)
        self.assertTrue(snap["has_inner_text"])
        self.assertEqual(snap["inner_text"], "")

        res = _build_obscura_scrape_result(snap, req)
        self.assertEqual(res.http_status, 200)
        self.assertEqual(res.visible_text_sample, "")
        self.assertTrue(res.visible_text_is_rendered)
        self.assertEqual(res.body_bytes, len(hidden_html.encode("utf-8")))

        # Wire response built by py_runtime must also preserve empty visible_text_sample.
        wire = _build_scrape_response(
            req,
            res,
            timing_ms=42,
            peak_memory_mb=1.0,
            memory_scope="process_fallback",
            supports_screenshots=False,
        )
        self.assertEqual(wire["visible_text_sample"], "")
        self.assertEqual(wire["visible_text_is_rendered"], True)
        self.assertEqual(wire["body_bytes"], len(hidden_html.encode("utf-8")))

    def test_exit_ip_geo_lookup_enforces_wall_clock_deadline_and_ignores_no_proxy(self) -> None:
        import os as _os
        import socket as _socket
        import threading as _threading
        import time as _time
        from unittest import mock as _mock

        # 1. Incomplete chunked header with Connection: close keeps http.client blocked inside
        # readline() after conn.sock has been cleared; timeout cleanup must still close the peer
        # socket promptly within total wall-clock timeout_sec.
        drip_srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        drip_srv.bind(("127.0.0.1", 0))
        drip_srv.listen(1)
        drip_port = drip_srv.getsockname()[1]
        peer_closed = _threading.Event()

        def serve_slow_drip() -> None:
            try:
                conn, _ = drip_srv.accept()
                try:
                    conn.recv(4096)
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Connection: close\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"Content-Type: application/json\r\n\r\n"
                    )
                    conn.settimeout(0.05)
                    # Continuously drip hex digits without ever sending CRLF so http.client's
                    # chunk-header readline() keeps resetting any socket inactivity timeout and
                    # stays blocked until our timeout handler explicitly closes the retained socket.
                    for _ in range(30):
                        try:
                            conn.sendall(b"0")
                        except OSError:
                            peer_closed.set()
                            return
                        try:
                            data = conn.recv(1)
                            if data == b"":
                                peer_closed.set()
                                return
                        except _socket.timeout:
                            pass
                        except OSError:
                            peer_closed.set()
                            return
                finally:
                    conn.close()
            finally:
                drip_srv.close()

        t1 = _threading.Thread(target=serve_slow_drip, daemon=True)
        t1.start()
        started = _time.monotonic()
        with _mock.patch.dict(_os.environ, {"NO_PROXY": "*", "no_proxy": "*"}):
            res = _lookup_exit_ip_geo(
                f"http://user:pass@127.0.0.1:{drip_port}",
                timeout_sec=0.2,
                target_host="ipinfo.io",
                target_port=80,
                use_tls=False,
            )
        elapsed = _time.monotonic() - started
        self.assertIsNone(res)
        self.assertLess(elapsed, 0.35, f"incomplete chunk header geo lookup exceeded wall-clock bound: {elapsed:.2f}s")
        self.assertTrue(peer_closed.wait(timeout=0.3), "peer socket was not closed promptly after geo timeout")
        t1.join(timeout=2.0)

        # 2. Valid proxy response succeeds strictly through proxy even with NO_PROXY=* set.
        ok_srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        ok_srv.bind(("127.0.0.1", 0))
        ok_srv.listen(1)
        ok_port = ok_srv.getsockname()[1]
        seen_req: list[bytes] = []

        def serve_ok() -> None:
            try:
                conn, _ = ok_srv.accept()
                try:
                    seen_req.append(conn.recv(4096))
                    body = b'{"timezone":"America/New_York","loc":"40.7128,-74.0060"}'
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        + str(len(body)).encode("ascii")
                        + b"\r\n\r\n"
                        + body
                    )
                finally:
                    conn.close()
            finally:
                ok_srv.close()

        t2 = _threading.Thread(target=serve_ok, daemon=True)
        t2.start()
        with _mock.patch.dict(_os.environ, {"NO_PROXY": "*", "no_proxy": "*"}):
            geo = _lookup_exit_ip_geo(
                f"http://user:pass@127.0.0.1:{ok_port}",
                timeout_sec=1.0,
                target_host="ipinfo.io",
                target_port=80,
                use_tls=False,
            )
        t2.join(timeout=2.0)
        self.assertEqual(geo, ("America/New_York", "40.7128,-74.0060"))
        self.assertEqual(len(seen_req), 1)
        self.assertIn(b"Proxy-Authorization: Basic ", seen_req[0])

        # 3. Slow-dripped CONNECT response headers in production TLS tunnel mode must
        # also terminate strictly within the wall-clock deadline.
        connect_srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        connect_srv.bind(("127.0.0.1", 0))
        connect_srv.listen(1)
        connect_port = connect_srv.getsockname()[1]

        def serve_slow_connect() -> None:
            try:
                conn, _ = connect_srv.accept()
                try:
                    conn.recv(4096)
                    for line in (
                        b"HTTP/1.1 200 Connection Established\r\n",
                        b"X-Drip-1: a\r\n",
                        b"X-Drip-2: b\r\n",
                        b"X-Drip-3: c\r\n",
                        b"X-Drip-4: d\r\n",
                        b"X-Drip-5: e\r\n",
                        b"X-Drip-6: f\r\n",
                        b"X-Drip-7: g\r\n",
                        b"\r\n",
                    ):
                        conn.sendall(line)
                        _time.sleep(0.08)
                except OSError:
                    pass
                finally:
                    conn.close()
            finally:
                connect_srv.close()

        t3 = _threading.Thread(target=serve_slow_connect, daemon=True)
        t3.start()
        started_c = _time.monotonic()
        res_c = _lookup_exit_ip_geo(
            f"http://user:pass@127.0.0.1:{connect_port}",
            timeout_sec=0.2,
            target_host="ipinfo.io",
            target_port=443,
            use_tls=True,
        )
        elapsed_c = _time.monotonic() - started_c
        t3.join(timeout=2.0)
        self.assertIsNone(res_c)
        self.assertLess(elapsed_c, 0.35, f"slow CONNECT headers exceeded wall-clock bound: {elapsed_c:.2f}s")

    def test_scrape_classifies_cdp_tunnel_errors_as_proxy_error(self) -> None:
        from unittest import mock as _mock
        from obscura import app as obscura_app

        for mode in ("page_navigate", "loading_failed"):
            class _FakeCDP:
                def __init__(self, _ws: Any) -> None:
                    self.session_id = ""
                    self.main_frame_id = ""
                    self.main_loader_id = ""
                    self.main_status = 0
                    self.main_headers: dict[str, Any] = {}
                    self.final_url = ""
                    self.nav_seq = 0
                    self.load_fired = False
                    self.network_idle_fired = False
                    self.loading_failed_error = ""

                def call(
                    self,
                    method: str,
                    params: dict[str, Any] | None = None,
                    *,
                    use_session: bool = True,
                    deadline: float = 0.0,
                ) -> dict[str, Any]:
                    if method == "Target.createTarget":
                        return {"targetId": "t1"}
                    if method == "Target.attachToTarget":
                        return {"sessionId": "s1"}
                    if method == "Page.navigate":
                        if mode == "page_navigate":
                            return {"errorText": "net::ERR_TUNNEL_CONNECTION_FAILED"}
                        return {"frameId": "f1", "loaderId": "l1"}
                    return {}

                def drain_until(self, _deadline: float, stop_predicate: Any = None) -> None:
                    if mode == "loading_failed":
                        self.loading_failed_error = "net::ERR_TUNNEL_CONNECTION_FAILED"

            class _FakeProc:
                pid = 999999
                stderr = None

                def poll(self) -> int:
                    return 0

                def terminate(self) -> None:
                    pass

                def wait(self, timeout: float | None = None) -> int:
                    return 0

            class _FakeWS:
                def __init__(self, _host: str, _port: int, _path: str, timeout: float = 0.0) -> None:
                    pass

                def close(self) -> None:
                    pass

            with (
                _mock.patch.object(obscura_app, "_pick_free_port", return_value=45123),
                _mock.patch.object(obscura_app.subprocess, "Popen", return_value=_FakeProc()),
                _mock.patch.object(obscura_app, "_wait_for_cdp_ready", return_value=None),
                _mock.patch.object(obscura_app, "_MinimalWS", _FakeWS),
                _mock.patch.object(obscura_app, "_ObscuraCDPSession", _FakeCDP),
            ):
                res = obscura_app.scrape(ScrapeRequest(url="https://example.com/", timeout_ms=5000))
                self.assertEqual(res.error_kind, "proxy_error", msg=mode)
                self.assertIn("ERR_TUNNEL_CONNECTION_FAILED", res.error_message, msg=mode)

    def test_obscura_cdp_second_main_navigation_preserves_status_and_headers(self) -> None:
        from obscura.app import _ObscuraCDPSession

        class _DummyWS:
            pass

        sess = _ObscuraCDPSession(_DummyWS())  # type: ignore[arg-type]
        # Navigation 1 commits HTTP 200.
        sess._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-1",
                    "requestId": "loader-1",
                    "response": {
                        "status": 200,
                        "url": "https://example.com/step1",
                        "headers": {"content-type": "text/html", "x-step": "1"},
                    },
                },
            }
        )
        sess._handle_event(
            {
                "method": "Page.frameNavigated",
                "params": {
                    "frame": {"id": "main-1", "loaderId": "loader-1", "url": "https://example.com/step1"}
                },
            }
        )
        self.assertEqual(sess.main_status, 200)
        self.assertEqual(sess.main_headers.get("x-step"), "1")

        # Unrelated iframe Document response with a distinct loaderId must NOT mutate nav 1.
        sess._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-iframe",
                    "requestId": "loader-iframe",
                    "response": {
                        "status": 404,
                        "url": "https://ads.example.net/frame",
                        "headers": {"x-iframe": "1"},
                    },
                },
            }
        )
        self.assertEqual(sess.main_status, 200)
        self.assertEqual(sess.main_headers.get("x-step"), "1")

        # Navigation 2's Network.responseReceived arrives before Page.frameNavigated.
        sess._handle_event(
            {
                "method": "Network.responseReceived",
                "params": {
                    "type": "Document",
                    "frameId": "main-1",
                    "loaderId": "loader-2",
                    "requestId": "loader-2",
                    "response": {
                        "status": 200,
                        "url": "https://example.com/step2",
                        "headers": {"content-type": "text/html", "x-step": "2"},
                    },
                },
            }
        )
        seq_before = sess.nav_seq
        sess._handle_event(
            {
                "method": "Page.frameNavigated",
                "params": {
                    "frame": {"id": "main-1", "loaderId": "loader-2", "url": "https://example.com/step2"}
                },
            }
        )
        self.assertEqual(sess.final_url, "https://example.com/step2")
        self.assertEqual(sess.main_status, 200)
        self.assertEqual(sess.main_headers.get("x-step"), "2")
        self.assertGreater(sess.nav_seq, seq_before)


if __name__ == "__main__":
    unittest.main()
