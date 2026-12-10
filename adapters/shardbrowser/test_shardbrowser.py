"""Regression tests for ShardBrowser CDP cleanup ordering and Xvfb X11 readiness probe."""

from __future__ import annotations

import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from _shared.py_runtime import ScrapeRequest

ADAPTERS_DIR = Path(__file__).resolve().parent.parent
XVFB_ENTRYPOINT = ADAPTERS_DIR / "_shared" / "entrypoint-xvfb.sh"


def _load_shardbrowser_module(
    fake_shardx: types.ModuleType,
    fake_patchright_sync: types.ModuleType,
) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(
        "shardbrowser_app_under_test",
        ADAPTERS_DIR / "shardbrowser" / "app.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    fake_patchright = types.ModuleType("patchright")
    fake_patchright.sync_api = fake_patchright_sync  # type: ignore[attr-defined]
    with mock.patch.dict(
        sys.modules,
        {
            "shardx": fake_shardx,
            "patchright": fake_patchright,
            "patchright.sync_api": fake_patchright_sync,
        },
    ):
        spec.loader.exec_module(mod)
    return mod


class TestShardBrowserCleanupOrder(unittest.TestCase):
    def test_cdp_connect_failure_stops_browser_and_applies_auto_geo_override(self) -> None:
        events: list[str] = []
        overrides_seen: list[dict[str, object]] = []
        launch_kwargs_seen: list[dict[str, object]] = []
        profiles_dirs_seen: list[str] = []

        class FakeProfile:
            def with_override(self, **kwargs: object) -> FakeProfile:
                overrides_seen.append(dict(kwargs))
                events.append("with_override")
                return self

        class FakeSession:
            cdp_url = "http://127.0.0.1:9222"

            def __init__(self, profiles_dir: str) -> None:
                self._profiles_dir = profiles_dir

            def stop(self) -> None:
                events.append(f"stop:exists={os.path.isdir(self._profiles_dir)}")

        class FakeShardX:
            def __init__(self, cache_dir: str | None = None, profiles_dir: str | None = None) -> None:
                self.cache_dir = cache_dir
                self.profiles_dir = profiles_dir or ""
                profiles_dirs_seen.append(self.profiles_dir)

            def create_profile(self, platform: str = "Windows") -> FakeProfile:
                events.append(f"create_profile:{platform}")
                return FakeProfile()

            def launch(self, profile: FakeProfile, **kwargs: object) -> FakeSession:
                launch_kwargs_seen.append(dict(kwargs))
                events.append("launch")
                return FakeSession(self.profiles_dir)

        class FailingChromium:
            def connect_over_cdp(self, url: str) -> object:
                events.append("connect_over_cdp_fail")
                raise RuntimeError("simulated CDP handshake failure")

        class FakePW:
            chromium = FailingChromium()

        @contextmanager
        def fake_sync_playwright():
            yield FakePW()

        fake_shardx = types.ModuleType("shardx")
        fake_shardx.ShardX = FakeShardX  # type: ignore[attr-defined]
        fake_patchright_sync = types.ModuleType("patchright.sync_api")
        fake_patchright_sync.sync_playwright = fake_sync_playwright  # type: ignore[attr-defined]

        mod = _load_shardbrowser_module(fake_shardx, fake_patchright_sync)
        with self.assertRaisesRegex(RuntimeError, "simulated CDP handshake failure"):
            mod._scrape_in_worker(
                ScrapeRequest(
                    url="https://example.com",
                    proxy_url="http://user:pass@proxy.example.com:8080",
                    timeout_ms=5000,
                )
            )

        self.assertEqual(
            events,
            ["create_profile:Windows", "with_override", "launch", "connect_over_cdp_fail", "stop:exists=True"],
        )
        self.assertEqual(len(profiles_dirs_seen), 1)
        self.assertTrue(bool(profiles_dirs_seen[0]))
        self.assertFalse(os.path.exists(profiles_dirs_seen[0]))
        self.assertEqual(
            overrides_seen,
            [{"timezone": "auto", "navigator": {"language": "auto"}, "geolocation": {"mode": "auto"}}],
        )
        self.assertEqual(launch_kwargs_seen[0].get("proxy"), "http://user:pass@proxy.example.com:8080")
        self.assertEqual(launch_kwargs_seen[0].get("headless"), False)


class TestXvfbHandshakeProbe(unittest.TestCase):
    def _run_probe_against_reply(self, reply_byte: bytes) -> int:
        # Extract and run the exact x11_ready function from entrypoint-xvfb.sh
        script_lines = XVFB_ENTRYPOINT.read_text(encoding="utf-8").splitlines()
        start = next(i for i, l in enumerate(script_lines) if l.startswith("x11_ready()"))
        end = next(i for i in range(start + 1, len(script_lines)) if script_lines[i] == "}")
        probe_fn = "\n".join(script_lines[start : end + 1])

        with tempfile.TemporaryDirectory(prefix="proxier-x11-test-") as td:
            sock_path = os.path.join(td, "X99")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(sock_path)
            srv.listen(1)

            def serve_once() -> None:
                try:
                    conn, _ = srv.accept()
                    try:
                        conn.recv(12)
                        conn.sendall(reply_byte)
                    finally:
                        conn.close()
                finally:
                    srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()
            proc = subprocess.run(
                ["sh", "-ec", f'{probe_fn}\nx11_ready "$1"', "_", sock_path],
                capture_output=True,
                timeout=5,
            )
            t.join(timeout=2)
            return proc.returncode

    def test_accepts_x11_setup_success(self) -> None:
        self.assertEqual(self._run_probe_against_reply(b"\x01"), 0)

    def test_rejects_x11_setup_failure_and_auth_required(self) -> None:
        self.assertNotEqual(self._run_probe_against_reply(b"\x00"), 0)
        self.assertNotEqual(self._run_probe_against_reply(b"\x02"), 0)

    def test_node_fallback_accepts_success_and_rejects_failure_without_python3(self) -> None:
        import shutil

        node_path = shutil.which("node")
        if not node_path:
            self.skipTest("node binary not available in PATH")
        script_lines = XVFB_ENTRYPOINT.read_text(encoding="utf-8").splitlines()
        start = next(i for i, l in enumerate(script_lines) if l.startswith("x11_ready()"))
        end = next(i for i in range(start + 1, len(script_lines)) if script_lines[i] == "}")
        probe_fn = "\n".join(script_lines[start : end + 1])

        def run_node_only(reply_byte: bytes) -> int:
            with tempfile.TemporaryDirectory(prefix="proxier-x11-node-test-") as td:
                bin_dir = os.path.join(td, "bin")
                os.makedirs(bin_dir)
                os.symlink(node_path, os.path.join(bin_dir, "node"))
                sock_path = os.path.join(td, "X99")
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(sock_path)
                srv.listen(1)

                def serve_once() -> None:
                    try:
                        conn, _ = srv.accept()
                        try:
                            conn.recv(12)
                            conn.sendall(reply_byte)
                        finally:
                            conn.close()
                    finally:
                        srv.close()

                t = threading.Thread(target=serve_once, daemon=True)
                t.start()
                proc = subprocess.run(
                    ["/bin/sh", "-ec", f'{probe_fn}\nx11_ready "$1"', "_", sock_path],
                    env={"PATH": bin_dir},
                    capture_output=True,
                    timeout=5,
                )
                t.join(timeout=2)
                return proc.returncode

        self.assertEqual(run_node_only(b"\x01"), 0)
        self.assertNotEqual(run_node_only(b"\x00"), 0)
        self.assertNotEqual(run_node_only(b"\x02"), 0)


if __name__ == "__main__":
    unittest.main()
