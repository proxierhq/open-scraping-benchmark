"""Botasaurus browser adapter (headed via Xvfb)."""

from __future__ import annotations

import os
import tempfile
import time
from typing import Any

from botasaurus_driver import Driver

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    is_timeout_error,
    looks_like_challenge,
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

    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec
    captured: dict[str, Any] = {
        "status": 0,
        "headers": {},
        "url": "",
        "main_frame_id": "",
        "nav_seq": 0,
    }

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

        # Always attach response listener; fall back to locking onto the first Document
        # frame ID if Page.getFrameTree was unavailable before navigation.
        if hasattr(driver, "after_response_received"):
            def _on_response(_request_id: Any, response: Any, event: Any) -> None:
                res_type = str(getattr(event, "type_", "") or "").lower()
                if not res_type.endswith("document"):
                    return
                frame_id = str(getattr(event, "frame_id", "") or "")
                if captured["main_frame_id"]:
                    if frame_id and frame_id != captured["main_frame_id"]:
                        return
                elif frame_id:
                    captured["main_frame_id"] = frame_id
                status = int(getattr(response, "status", 0) or 0)
                if status > 0:
                    captured["status"] = status
                    raw_h = getattr(response, "headers", None)
                    captured["headers"] = dict(raw_h) if isinstance(raw_h, dict) else {}
                    captured["url"] = str(getattr(response, "url", "") or "")
                    captured["nav_seq"] = int(captured["nav_seq"]) + 1

            try:
                driver.after_response_received(_on_response)
            except Exception:
                pass

        nav_timeout = max(5, int(deadline - time.monotonic()))
        try:
            driver.get(req.url, timeout=nav_timeout)
        except Exception as exc:
            if not is_timeout_error(exc):
                raise
            partial_html = ""
            try:
                partial_html = str(driver.page_html or "")
            except Exception:
                partial_html = ""
            if int(captured["status"]) <= 0 and len(partial_html) < 200:
                raise

        def _read_page() -> tuple[str, str, str]:
            html_val = ""
            for _ in range(3):
                try:
                    html_val = str(driver.page_html or "")
                    break
                except Exception:
                    time.sleep(0.3)
            try:
                url_val = str(getattr(driver, "current_url", "") or "")
            except Exception:
                url_val = ""
            try:
                title_val = str(getattr(driver, "title", "") or "")
            except Exception:
                title_val = ""
            return html_val, url_val, title_val

        html_text, final_url, title = _read_page()

        # Bounded challenge-settle loop (up to 12s within timeout_ms) for JS challenges.
        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            int(captured["status"]),
            captured["headers"],
            title,
            html_text,
        ):
            time.sleep(min(1.0, max(0.25, settle_deadline - time.monotonic())))
            html_text, final_url, title = _read_page()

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

        if not final_url or final_url == "about:blank":
            final_url = str(captured["url"] or req.url)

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
