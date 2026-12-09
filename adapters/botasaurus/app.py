"""Botasaurus browser adapter (headed via Xvfb)."""

from __future__ import annotations

import os
import tempfile
import time
from typing import Any

from botasaurus_driver import Driver

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    RENDERED_SNAPSHOT_CDP_JS,
    ScrapeRequest,
    ScrapeResult,
    extract_html_metadata,
    filter_headers_subset,
    is_navigation_in_flight_error,
    is_timeout_error,
    looks_like_challenge,
    parse_rendered_snapshot_payload,
    resolve_package_version,
    serve_adapter,
)


def _read_botasaurus_snapshot(
    driver: Any,
    captured: dict[str, Any],
    deadline: float,
) -> dict[str, Any]:
    """Read an atomic single-eval JS snapshot paired with main-frame status/headers."""
    for attempt in range(2):
        if time.monotonic() >= deadline:
            break
        nav_seq_before = int(captured.get("nav_seq") or 0)
        status_before = int(captured.get("status") or 0)
        headers_before = dict(captured.get("headers") or {})
        cap_url_before = str(captured.get("url") or "")

        parsed: dict[str, Any] | None = None
        if hasattr(driver, "run_js") and callable(getattr(driver, "run_js", None)):
            try:
                raw = driver.run_js(f"return {RENDERED_SNAPSHOT_CDP_JS};")
                parsed = parse_rendered_snapshot_payload(raw)
            except Exception as exc:
                if attempt == 0 and is_navigation_in_flight_error(exc) and (deadline - time.monotonic()) > 0.3:
                    time.sleep(min(0.25, max(0.05, deadline - time.monotonic())))
                    continue
                parsed = None

        if parsed is None:
            html_val = ""
            for _ in range(2):
                if time.monotonic() >= deadline:
                    break
                try:
                    html_val = str(driver.page_html or "")
                    break
                except Exception:
                    sleep_s = min(0.25, max(0.0, deadline - time.monotonic()))
                    if sleep_s > 0:
                        time.sleep(sleep_s)
            try:
                url_val = str(getattr(driver, "current_url", "") or "")
            except Exception:
                url_val = ""
            try:
                title_val = str(getattr(driver, "title", "") or "")
            except Exception:
                title_val = ""
            parsed = {
                "html": html_val,
                "inner_text": "",
                "has_inner_text": False,
                "title": title_val,
                "url": url_val,
            }

        nav_seq_after = int(captured.get("nav_seq") or 0)
        if nav_seq_after != nav_seq_before and attempt == 0 and (deadline - time.monotonic()) > 0.25:
            continue
        return {
            **parsed,
            "status": status_before,
            "headers": headers_before,
            "cap_url": cap_url_before,
            "nav_seq": nav_seq_before,
        }

    return {
        "html": "",
        "inner_text": "",
        "has_inner_text": False,
        "title": "",
        "url": "",
        "status": int(captured.get("status") or 0),
        "headers": dict(captured.get("headers") or {}),
        "cap_url": str(captured.get("url") or ""),
        "nav_seq": int(captured.get("nav_seq") or 0),
    }


def _capture_botasaurus_screenshot_and_sync(
    driver: Any,
    req: ScrapeRequest,
    captured: dict[str, Any],
    snap: dict[str, Any],
    deadline: float,
) -> tuple[bytes | None, dict[str, Any]]:
    """Capture optional screenshot and re-read an atomic post-screenshot snapshot
    so screenshot, DOM, innerText, title, URL, status, and headers stay aligned."""
    screenshot_bytes: bytes | None = None
    screenshot_attempted = False
    if req.capture_screenshot:
        for attempt in range(2):
            if (deadline - time.monotonic()) <= 0.3:
                break
            screenshot_attempted = True
            tmp_path = ""
            try:
                with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
                    tmp_path = tf.name
                driver.save_screenshot(tmp_path)
                if os.path.exists(tmp_path):
                    with open(tmp_path, "rb") as fh:
                        screenshot_bytes = fh.read()
                break
            except Exception as exc:
                if (
                    attempt == 0
                    and is_navigation_in_flight_error(exc)
                    and (deadline - time.monotonic()) > 0.5
                ):
                    time.sleep(min(0.4, max(0.05, deadline - time.monotonic() - 0.2)))
                    continue
                screenshot_bytes = None
                break
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

    try:
        cur_url = str(getattr(driver, "current_url", "") or "")
    except Exception:
        cur_url = ""
    url_shifted = bool(cur_url and cur_url != "about:blank" and cur_url != snap.get("url"))
    nav_shifted = int(captured.get("nav_seq") or 0) != int(snap.get("nav_seq") or 0)
    if (screenshot_attempted or nav_shifted or url_shifted) and (deadline - time.monotonic()) > 0.15:
        try:
            post_snap = _read_botasaurus_snapshot(driver, captured, deadline)
            if post_snap.get("html") or post_snap.get("has_inner_text"):
                snap = post_snap
        except Exception:
            pass
    return screenshot_bytes, snap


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

        snap = _read_botasaurus_snapshot(driver, captured, deadline)

        # Bounded challenge-settle loop (up to 12s within timeout_ms) for JS challenges.
        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            snap["status"],
            snap["headers"],
            snap["title"],
            snap["html"],
            snap["inner_text"] if snap["has_inner_text"] else None,
        ):
            time.sleep(min(1.0, max(0.25, settle_deadline - time.monotonic())))
            snap = _read_botasaurus_snapshot(driver, captured, deadline)

        screenshot_bytes, snap = _capture_botasaurus_screenshot_and_sync(
            driver, req, captured, snap, deadline
        )

        html_text = str(snap["html"] or "")
        headers_subset = filter_headers_subset(snap["headers"], req.proxy_url)
        content_type = headers_subset.get("content-type", "")
        if not content_type and html_text:
            content_type = "text/html; charset=utf-8"

        final_url = str(snap["url"] or "")
        if not final_url or final_url == "about:blank":
            final_url = str(snap["cap_url"] or req.url)

        has_inner_text = bool(snap["has_inner_text"])
        visible_text_sample = (
            str(snap["inner_text"] or "")
            if has_inner_text
            else extract_html_metadata(html_text)[1]
        )

        return ScrapeResult(
            http_status=int(snap["status"]),
            final_url=final_url,
            title=str(snap["title"] or ""),
            content_type=content_type,
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            visible_text_sample=visible_text_sample,
            visible_text_is_rendered=has_inner_text,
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
