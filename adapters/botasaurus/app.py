"""Botasaurus browser adapter (headed via Xvfb)."""

from __future__ import annotations

import os
import tempfile
from typing import Any

from botasaurus_driver import Driver

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    resolve_package_version,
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

    captured: dict[str, Any] = {"status": 0, "headers": {}, "main_frame_id": ""}

    driver = Driver(**driver_kwargs)
    try:
        # Obtain the real root frame ID via CDP Page.getFrameTree before attaching listeners.
        if hasattr(driver, "run_cdp_command"):
            try:
                from botasaurus_driver import cdp as b_cdp  # type: ignore

                tree = driver.run_cdp_command(b_cdp.page.get_frame_tree())
                frame = getattr(tree, "frame", None)
                fid = getattr(frame, "id_", None) or getattr(frame, "id", None)
                if fid:
                    captured["main_frame_id"] = str(fid)
            except Exception:
                pass

        # Record real top-level Document HTTP status/headers strictly for the known root frame.
        if captured["main_frame_id"] and hasattr(driver, "after_response_received"):
            def _on_response(_request_id: Any, response: Any, event: Any) -> None:
                res_type = str(getattr(event, "type_", "") or "").lower()
                if not res_type.endswith("document"):
                    return
                frame_id = str(getattr(event, "frame_id", "") or "")
                if not frame_id or frame_id != captured["main_frame_id"]:
                    return
                status = int(getattr(response, "status", 0) or 0)
                if status > 0:
                    captured["status"] = status
                    captured["headers"] = getattr(response, "headers", None) or {}

            try:
                driver.after_response_received(_on_response)
            except Exception:
                pass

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

        headers_subset = filter_headers_subset(captured["headers"], req.proxy_url)
        content_type = headers_subset.get("content-type", "")
        if not content_type and html_text:
            content_type = "text/html; charset=utf-8"

        return ScrapeResult(
            http_status=int(captured["status"]),
            final_url=final_url,
            title=title,
            content_type=content_type,
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            headers_subset=headers_subset,
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )
    finally:
        try:
            driver.close()
        except Exception:
            pass


if __name__ == "__main__":
    serve_adapter("botasaurus", scrape, supports_screenshots=True, tool_version=resolve_package_version("botasaurus-driver"))
