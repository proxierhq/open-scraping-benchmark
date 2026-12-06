"""Botasaurus browser adapter (headed via Xvfb)."""

from __future__ import annotations

import os
import tempfile
from typing import Any

from botasaurus_driver import Driver

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    serve_adapter,
)


def scrape(req: ScrapeRequest) -> ScrapeResult:
    driver_kwargs: dict[str, Any] = {
        "headless": False,
        "window_size": (1280, 720),
        "arguments": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if req.proxy_url:
        driver_kwargs["proxy"] = req.proxy_url

    driver = Driver(**driver_kwargs)
    try:
        driver.get(req.url, timeout=max(5, int(req.timeout_ms / 1000)))
        html_text = str(driver.page_html or "")
        final_url = str(getattr(driver, "current_url", "") or req.url)
        title = str(getattr(driver, "title", "") or "")

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot:
            tmp_path = ""
            try:
                with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
                    tmp_path = tf.name
                driver.save_screenshot(tmp_path)
                if os.path.exists(tmp_path):
                    with open(tmp_path, "rb") as fh:
                        screenshot_bytes = fh.read()
            except Exception:
                screenshot_bytes = None
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

        http_status = 200 if html_text else 0
        return ScrapeResult(
            http_status=http_status,
            final_url=final_url,
            title=title,
            content_type="text/html; charset=utf-8" if html_text else "",
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset={"content-type": "text/html; charset=utf-8"} if html_text else {},
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )
    finally:
        try:
            driver.close()
        except Exception:
            pass


if __name__ == "__main__":
    serve_adapter("botasaurus", scrape, supports_screenshots=True)
