"""Regression tests for ShardBrowser CDP cleanup ordering and Xvfb X11 readiness probe."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from unittest import mock

from _shared.py_runtime import ScrapeRequest

ADAPTERS_DIR = Path(__file__).resolve().parent.parent
XVFB_ENTRYPOINT = ADAPTERS_DIR / "_shared" / "entrypoint-xvfb.sh"


def _load_shardbrowser_module(fake_shardx: types.ModuleType) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(
        "shardbrowser_app_under_test",
        ADAPTERS_DIR / "shardbrowser" / "app.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, {"shardx": fake_shardx}):
        spec.loader.exec_module(mod)
    return mod


class TestShardBrowserCleanupOrder(unittest.TestCase):
    def test_cdp_connect_failure_stops_browser_before_removing_profile(self) -> None:
        events: list[str] = []
        created_profile_dirs: list[str] = []

        class FakeSession:
            cdp_url = "http://127.0.0.1:9222"

            def __init__(self, profile_dir: str) -> None:
                self._profile_dir = profile_dir

            def stop(self) -> None:
                # Profile directory MUST still exist while Chromium is being stopped.
                events.append(f"stop:exists={os.path.isdir(self._profile_dir)}")

        class FakeShardX:
            def __init__(self, profiles_dir: str | None = None) -> None:
                self.profiles_dir = profiles_dir

            def list_profiles(self) -> list[str]:
                return ["win-rtx4060"]

            def launch(self, fingerprint: str | None = None, **kwargs: object) -> FakeSession:
                user_data_dir = str(kwargs["user_data_dir"])
                created_profile_dirs.append(user_data_dir)
                events.append("launch")
                return FakeSession(user_data_dir)

        class FailingChromium:
            async def connect_over_cdp(self, url: str) -> object:
                events.append("connect_over_cdp_fail")
                raise RuntimeError("simulated CDP handshake failure")

        class FakePW:
            chromium = FailingChromium()

        @asynccontextmanager
        async def fake_async_playwright():
            yield FakePW()

        fake_shardx = types.ModuleType("shardx")
        fake_shardx.ShardX = FakeShardX  # type: ignore[attr-defined]
        fake_shardx.async_playwright = fake_async_playwright  # type: ignore[attr-defined]

        mod = _load_shardbrowser_module(fake_shardx)
        with self.assertRaisesRegex(RuntimeError, "simulated CDP handshake failure"):
            asyncio.run(mod._scrape_async(ScrapeRequest(url="https://example.com", timeout_ms=5000)))

        self.assertEqual(events, ["launch", "connect_over_cdp_fail", "stop:exists=True"])
        self.assertEqual(len(created_profile_dirs), 1)
        self.assertFalse(os.path.exists(created_profile_dirs[0]))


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


if __name__ == "__main__":
    unittest.main()
