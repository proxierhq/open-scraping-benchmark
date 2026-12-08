"""SeleniumBase UC + CDP mode adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
import os
import tempfile
import time
from typing import Any
from urllib.parse import urlparse

import mycdp
from seleniumbase import SB

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    ScrapeRequest,
    ScrapeResult,
    filter_headers_subset,
    looks_like_challenge,
    resolve_package_version,
    serve_adapter,
)


def _format_sb_proxy(proxy_url: str) -> str | None:
    """Format proxy_url as [user:pass@]host[:port] while preserving percent-encoding
    so reserved '@' or ':' characters in credentials never confuse SeleniumBase's parser."""
    cleaned = (proxy_url or "").strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if not parsed.hostname:
        return None
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    host_port = f"{host}:{parsed.port}" if parsed.port else host
    if parsed.username is not None:
        creds = f"{parsed.username}:{parsed.password or ''}"
        return f"{creds}@{host_port}"
    return host_port


def _cdp_navigate_bounded(sb: Any, url: str, deadline: float) -> bool:
    """Drive sb.cdp.page.get() and page.wait() directly with req.timeout_ms bounds
    instead of sb.cdp.open()'s hardcoded 90s + 75s timeouts. Returns True if navigation
    timed out before completing."""
    loop = sb.cdp.loop
    page = sb.cdp.page
    nav_budget = max(1.0, deadline - time.monotonic())
    timed_out = False
    try:
        loop.run_until_complete(asyncio.wait_for(page.get(url), timeout=nav_budget))
    except asyncio.TimeoutError:
        timed_out = True
    rem = deadline - time.monotonic()
    if not timed_out and rem > 1.5:
        wait_budget = min(2.5, rem * 0.25)
        try:
            loop.run_until_complete(asyncio.wait_for(page.wait(), timeout=wait_budget))
        except Exception:
            pass
    return timed_out


def scrape(req: ScrapeRequest) -> ScrapeResult:
    sb_kwargs: dict[str, Any] = {
        "uc": True,
        "headed": True,
        "headless": False,
        "page_load_strategy": "normal",
    }
    sb_proxy = _format_sb_proxy(req.proxy_url)
    if sb_proxy:
        sb_kwargs["proxy"] = sb_proxy

    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec

    with SB(**sb_kwargs) as sb:
        sb.activate_cdp_mode("about:blank")

        captured: dict[str, Any] = {
            "status": 0,
            "headers": {},
            "url": "",
            "main_frame_id": "",
            "nav_seq": 0,
        }

        try:
            tree = sb.cdp.get_frame_tree()
            frame = getattr(tree, "frame", None)
            fid = getattr(frame, "id_", None) or getattr(frame, "id", None)
            if fid:
                captured["main_frame_id"] = str(fid)
        except Exception:
            pass

        def _on_response(event: mycdp.network.ResponseReceived) -> None:
            try:
                res_type = str(getattr(event, "type_", "") or "").lower()
                if not res_type.endswith("document"):
                    return
                frame_id = str(getattr(event, "frame_id", "") or "")
                if captured["main_frame_id"]:
                    if frame_id and frame_id != captured["main_frame_id"]:
                        return
                elif frame_id:
                    captured["main_frame_id"] = frame_id
                resp = getattr(event, "response", None)
                status = int(getattr(resp, "status", 0) or 0)
                if status > 0:
                    captured["status"] = status
                    raw_h = getattr(resp, "headers", None)
                    captured["headers"] = dict(raw_h) if isinstance(raw_h, dict) else {}
                    captured["url"] = str(getattr(resp, "url", "") or "")
                    captured["nav_seq"] = int(captured["nav_seq"]) + 1
            except Exception:
                pass

        sb.cdp.add_handler(mycdp.network.ResponseReceived, _on_response)
        nav_timed_out = _cdp_navigate_bounded(sb, req.url, deadline)

        def _read_page() -> tuple[str, str, str]:
            html_val = ""
            for _ in range(3):
                if time.monotonic() >= deadline + 1.0:
                    break
                try:
                    html_val = str(sb.cdp.get_page_source() or "")
                    break
                except Exception:
                    if time.monotonic() >= deadline:
                        break
                    sb.cdp.sleep(0.25)
            try:
                title_val = str(sb.cdp.get_title() or "")
            except Exception:
                title_val = ""
            try:
                url_val = str(sb.cdp.get_current_url() or "")
            except Exception:
                url_val = ""
            return html_val, title_val, url_val

        html_text, title, final_url = _read_page()
        if nav_timed_out and int(captured["status"]) <= 0 and len(html_text) < 200:
            raise TimeoutError(f"seleniumbase navigation exceeded timeout_ms={req.timeout_ms}")

        # Bounded challenge-settle loop (up to 12s within timeout_ms) for JS challenges.
        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            int(captured["status"]),
            captured["headers"],
            title,
            html_text,
        ):
            step = min(1.0, max(0.25, settle_deadline - time.monotonic()))
            sb.cdp.sleep(step)
            html_text, title, final_url = _read_page()

        screenshot_bytes: bytes | None = None
        if req.capture_screenshot and time.monotonic() < deadline + 1.0:
            tmp_path = ""
            try:
                with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
                    tmp_path = tf.name
                sb.cdp.save_screenshot(tmp_path)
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


if __name__ == "__main__":
    serve_adapter("seleniumbase", scrape, supports_screenshots=True, tool_version=resolve_package_version("seleniumbase"))
