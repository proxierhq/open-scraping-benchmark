"""Unit tests for Obscura proxy validation and private-network flag gating."""

from __future__ import annotations

import unittest

from _shared.py_runtime import ScrapeRequest
from obscura.app import build_fetch_command, scrape, validate_proxy_url


class TestObscuraProxyGating(unittest.TestCase):
    def test_malformed_proxy_fails_closed_without_launching(self) -> None:
        for bad in (
            "not-a-url",
            "ftp://proxy.example.com:8080",
            "http://proxy.example.com",
            "http://user:pass@proxy.example.com:99999",
            "http://proxy.example.com:8080/bad\nline",
        ):
            with self.assertRaises(ValueError):
                validate_proxy_url(bad)
            res = scrape(ScrapeRequest(url="https://example.com", proxy_url=bad, timeout_ms=5000))
            self.assertEqual(res.error_kind, "proxy_error")
            self.assertEqual(res.http_status, 0)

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


if __name__ == "__main__":
    unittest.main()
