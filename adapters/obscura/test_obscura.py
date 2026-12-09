"""Unit tests for Obscura proxy validation, canonicalization, and private-network flag gating."""

from __future__ import annotations

import unittest

from _shared.py_runtime import ScrapeRequest, _build_scrape_response, scrub_proxy_credentials
from obscura.app import (
    _MinimalWS,
    _ObscuraCDPSession,
    _build_obscura_scrape_result,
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
        self.assertEqual(wire["body_bytes"], len(hidden_html.encode("utf-8")))


if __name__ == "__main__":
    unittest.main()
