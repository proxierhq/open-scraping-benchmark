"""Zendriver pure CDP stealth browser adapter (headed via Xvfb)."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any
from urllib.parse import urlparse

import zendriver as zd
from zendriver import cdp

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    RENDERED_SNAPSHOT_CDP_JS,
    ScrapeRequest,
    ScrapeResult,
    extract_html_metadata_with_count,
    filter_headers_subset,
    init_cdp_nav_state,
    is_navigation_in_flight_error,
    looks_like_challenge,
    parse_proxy_url,
    parse_rendered_snapshot_payload,
    record_cdp_document_response,
    record_cdp_frame_navigated,
    record_cdp_same_document_nav,
    resolve_package_version,
    select_cdp_final_url,
    serve_adapter,
)

_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "socks4": 1080,
    "socks4a": 1080,
    "socks5": 1080,
    "socks5h": 1080,
}


def _parse_host_port(raw_origin: str) -> tuple[str, int | None] | None:
    cleaned = (raw_origin or "").strip()
    if not cleaned:
        return None
    candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
    parsed = urlparse(candidate)
    if not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    port = parsed.port
    if port is None and "://" in cleaned:
        port = _DEFAULT_PORTS.get(parsed.scheme.lower())
    return host, port


def _matches_proxy_origin(auth_challenge: Any, proxy_server: str) -> bool:
    if not auth_challenge or not proxy_server:
        return False
    source = str(getattr(auth_challenge, "source", "") or "")
    if source.lower() != "proxy":
        return False
    proxy_hp = _parse_host_port(proxy_server)
    chal_hp = _parse_host_port(str(getattr(auth_challenge, "origin", "") or ""))
    if proxy_hp is None or chal_hp is None:
        return False
    return proxy_hp[1] is not None and chal_hp[1] is not None and proxy_hp == chal_hp


async def _wait_for_document_ready(
    page: Any,
    deadline: float,
    *,
    max_wait_sec: float = 2.0,
) -> None:
    """Wait briefly for document.readyState === 'complete' within remaining budget."""
    ready_deadline = min(deadline, time.monotonic() + max(0.0, max_wait_sec))
    while time.monotonic() < ready_deadline:
        rem = ready_deadline - time.monotonic()
        if rem <= 0.05:
            break
        try:
            ready_state: Any = await asyncio.wait_for(
                page.evaluate("document.readyState"),
                timeout=min(1.0, rem),
            )
            if isinstance(ready_state, str) and ready_state.strip().lower() == "complete":
                return
        except Exception:
            pass
        sleep_sec = min(0.2, ready_deadline - time.monotonic())
        if sleep_sec > 0:
            await asyncio.sleep(sleep_sec)


async def _read_zendriver_snapshot(
    page: Any,
    captured: dict[str, Any],
    deadline: float,
) -> dict[str, Any]:
    """Read an atomic single-eval JS snapshot paired with main-frame status/headers."""
    for attempt in range(2):
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        nav_seq_before = int(captured.get("nav_seq") or 0)
        status_before = int(captured.get("status") or 0)
        headers_before = dict(captured.get("headers") or {})
        cap_url_before = str(captured.get("url") or "").strip()
        if not captured.get("frame_navigated_seen") and not cap_url_before.lower().startswith("chrome-error://"):
            target_url = str(
                getattr(getattr(page, "target", None), "url", "")
                or getattr(page, "url", "")
                or ""
            ).strip()
            if target_url.lower().startswith("chrome-error://"):
                cap_url_before = target_url
                status_before = 0
                headers_before = {}
            elif status_before <= 0 and hasattr(page, "send") and hasattr(cdp, "page") and hasattr(cdp.page, "get_frame_tree"):
                rem_tree = deadline - time.monotonic()
                if rem_tree > 0.3:
                    try:
                        tree = await asyncio.wait_for(
                            page.send(cdp.page.get_frame_tree()),
                            timeout=min(1.5, rem_tree),
                        )
                        frame_url = str(getattr(getattr(tree, "frame", None), "url", "") or "").strip()
                        if frame_url.lower().startswith("chrome-error://"):
                            cap_url_before = frame_url
                            status_before = 0
                            headers_before = {}
                    except Exception:
                        pass

        parsed: dict[str, Any] | None = None
        rem_eval = deadline - time.monotonic()
        if rem_eval > 0:
            try:
                raw: Any = await asyncio.wait_for(
                    page.evaluate(RENDERED_SNAPSHOT_CDP_JS),
                    timeout=min(4.0, rem_eval),
                )
                parsed = parse_rendered_snapshot_payload(raw)
            except Exception as exc:
                if attempt == 0 and is_navigation_in_flight_error(exc) and (deadline - time.monotonic()) > 0.3:
                    sleep_s = min(0.25, deadline - time.monotonic())
                    if sleep_s > 0:
                        await asyncio.sleep(sleep_s)
                    continue
                parsed = None

        if parsed is None:
            html_val = ""
            for _ in range(2):
                r_html = deadline - time.monotonic()
                if r_html <= 0:
                    break
                try:
                    html_val = str(
                        await asyncio.wait_for(page.get_content(), timeout=min(4.0, r_html))
                        or ""
                    )
                    break
                except Exception:
                    sleep_s = min(0.25, deadline - time.monotonic())
                    if sleep_s > 0:
                        await asyncio.sleep(sleep_s)
            title_val = ""
            r_title = deadline - time.monotonic()
            if r_title > 0:
                try:
                    raw_t: Any = await asyncio.wait_for(page.evaluate("document.title"), timeout=min(2.0, r_title))
                    if isinstance(raw_t, str):
                        title_val = raw_t
                except Exception:
                    title_val = ""
            url_val = ""
            r_url = deadline - time.monotonic()
            if r_url > 0:
                try:
                    raw_u: Any = await asyncio.wait_for(page.evaluate("window.location.href"), timeout=min(2.0, r_url))
                    if isinstance(raw_u, str):
                        url_val = raw_u.strip()
                        if url_val.lower().startswith("chrome-error://"):
                            url_val = ""
                except Exception:
                    fallback_browser_url = str(getattr(page, "url", "") or "").strip()
                    if fallback_browser_url.lower().startswith("chrome-error://"):
                        if not captured.get("frame_navigated_seen"):
                            cap_url_before = fallback_browser_url
                            status_before = 0
                            headers_before = {}
                        url_val = ""
                    else:
                        url_val = fallback_browser_url
            parsed = {
                "html": html_val,
                "inner_text": "",
                "inner_text_len": 0,
                "has_inner_text": False,
                "title": title_val,
                "url": url_val,
            }

        nav_seq_after = int(captured.get("nav_seq") or 0)
        if nav_seq_after != nav_seq_before and attempt == 0 and (deadline - time.monotonic()) > 0.2:
            continue
        return {
            **parsed,
            "status": status_before,
            "headers": headers_before,
            "cap_url": cap_url_before,
            "nav_seq": nav_seq_before,
            "nav_drifted": nav_seq_after != nav_seq_before,
        }

    return {
        "html": "",
        "inner_text": "",
        "has_inner_text": False,
        "title": "",
        "url": str(getattr(page, "url", "") or ""),
        "status": int(captured.get("status") or 0),
        "headers": dict(captured.get("headers") or {}),
        "cap_url": str(captured.get("url") or ""),
        "nav_seq": int(captured.get("nav_seq") or 0),
        "nav_drifted": False,
    }


async def _capture_zendriver_screenshot_and_sync(
    page: Any,
    req: ScrapeRequest,
    captured: dict[str, Any],
    snap: dict[str, Any],
    deadline: float,
) -> tuple[bytes | None, dict[str, Any]]:
    """Capture optional screenshot and re-read an atomic post-screenshot snapshot
    so screenshot, DOM, innerText, title, URL, status, and headers stay aligned."""
    pre_shot_nav_seq = int(snap.get("nav_seq") or 0)
    pre_shot_url = str(snap.get("url") or "")
    screenshot_bytes: bytes | None = None
    screenshot_attempted = False
    screenshot_retried = False
    if req.capture_screenshot:
        for attempt in range(2):
            rem_shot = deadline - time.monotonic()
            if rem_shot <= 0.25:
                break
            screenshot_attempted = True
            try:
                shot_b64 = await asyncio.wait_for(
                    page.screenshot_b64(format="png"),
                    timeout=min(5.0, rem_shot),
                )
                if shot_b64:
                    screenshot_bytes = base64.b64decode(shot_b64)
                break
            except Exception as exc:
                if (
                    attempt == 0
                    and is_navigation_in_flight_error(exc)
                    and (deadline - time.monotonic()) > 0.4
                ):
                    screenshot_retried = True
                    sleep_s = min(0.4, deadline - time.monotonic() - 0.2)
                    if sleep_s > 0:
                        await asyncio.sleep(sleep_s)
                    continue
                screenshot_bytes = None
                break

    seq_after_shot = int(captured.get("nav_seq") or 0)
    url_after_shot = str(getattr(page, "url", "") or "")
    url_shifted = bool(url_after_shot and url_after_shot != "about:blank" and url_after_shot != pre_shot_url)
    nav_shifted = seq_after_shot != pre_shot_nav_seq
    shot_drifted = nav_shifted or url_shifted or screenshot_retried
    post_sync_ok = False

    if (screenshot_attempted or nav_shifted or url_shifted) and (deadline - time.monotonic()) > 0.15:
        refresh_seq_before = int(captured.get("nav_seq") or 0)
        try:
            post_snap = await _read_zendriver_snapshot(page, captured, deadline)
            refresh_seq_after = int(captured.get("nav_seq") or 0)
            has_content = bool(post_snap.get("html") or post_snap.get("has_inner_text"))
            crossed_nav_during_refresh = (
                refresh_seq_after != refresh_seq_before
                or int(post_snap.get("nav_seq") or 0) != refresh_seq_after
                or bool(post_snap.get("nav_drifted"))
            )
            if has_content and not crossed_nav_during_refresh:
                snap = post_snap
                post_url = str(post_snap.get("url") or "")
                url_changed_during_refresh = bool(
                    url_after_shot
                    and url_after_shot != "about:blank"
                    and post_url
                    and post_url != "about:blank"
                    and post_url != url_after_shot
                )
                post_sync_ok = refresh_seq_after == seq_after_shot and not url_changed_during_refresh
            elif has_content and not bool(post_snap.get("nav_drifted")):
                snap = post_snap
                post_sync_ok = False
        except Exception:
            post_sync_ok = False

    if screenshot_bytes is not None:
        if shot_drifted and not post_sync_ok:
            screenshot_bytes = None
        elif int(snap.get("nav_seq") or 0) != seq_after_shot:
            screenshot_bytes = None
    return screenshot_bytes, snap


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec

    proxy_cfg = parse_proxy_url(req.proxy_url)
    proxy_server = proxy_cfg["server"] if proxy_cfg else ""
    proxy_auth: tuple[str, str] | None = None
    if proxy_cfg and ("username" in proxy_cfg or "password" in proxy_cfg):
        proxy_auth = (proxy_cfg.get("username", ""), proxy_cfg.get("password", ""))

    browser_args = [
        "--window-size=1280,720",
        "--disable-dev-shm-usage",
    ]
    if proxy_server:
        browser_args.append(f"--proxy-server={proxy_server}")
        browser_args.append("--proxy-bypass-list=<-loopback>")

    browser = await zd.start(
        headless=False,
        sandbox=False,
        browser_args=browser_args,
    )
    try:
        page = await asyncio.wait_for(
            browser.get("about:blank"),
            timeout=min(10.0, max(2.0, deadline - time.monotonic())),
        )

        captured = init_cdp_nav_state()

        rem_tree = deadline - time.monotonic()
        if rem_tree > 0.05:
            try:
                frame_tree = await asyncio.wait_for(
                    page.send(cdp.page.get_frame_tree()),
                    timeout=min(2.0, rem_tree),
                )
                frame = getattr(frame_tree, "frame", None)
                frame_id = getattr(frame, "id_", None) or getattr(frame, "id", None)
                if frame_id:
                    captured["main_frame_id"] = str(frame_id)
            except Exception:
                pass

        rem_net = deadline - time.monotonic()
        if rem_net <= 0:
            raise asyncio.TimeoutError("zendriver scrape exceeded timeout_ms before network.enable")
        await asyncio.wait_for(page.send(cdp.network.enable()), timeout=min(3.0, rem_net))

        rem_page = deadline - time.monotonic()
        if rem_page > 0.05 and hasattr(cdp, "page") and hasattr(cdp.page, "enable"):
            try:
                await asyncio.wait_for(page.send(cdp.page.enable()), timeout=min(2.0, rem_page))
            except Exception:
                pass

        if proxy_auth is not None:
            async def _on_paused(event: cdp.fetch.RequestPaused) -> None:
                try:
                    await page.send(cdp.fetch.continue_request(request_id=event.request_id))
                except Exception:
                    pass

            async def _on_auth(event: cdp.fetch.AuthRequired) -> None:
                try:
                    challenge = getattr(event, "auth_challenge", None)
                    if _matches_proxy_origin(challenge, proxy_server):
                        resp = cdp.fetch.AuthChallengeResponse(
                            response="ProvideCredentials",
                            username=proxy_auth[0],
                            password=proxy_auth[1],
                        )
                    elif str(getattr(challenge, "source", "") or "").lower() == "proxy":
                        resp = cdp.fetch.AuthChallengeResponse(response="CancelAuth")
                    else:
                        resp = cdp.fetch.AuthChallengeResponse(response="Default")
                    await page.send(
                        cdp.fetch.continue_with_auth(
                            request_id=event.request_id,
                            auth_challenge_response=resp,
                        )
                    )
                except Exception:
                    pass

            page.add_handler(cdp.fetch.RequestPaused, _on_paused)
            page.add_handler(cdp.fetch.AuthRequired, _on_auth)
            await page.send(cdp.fetch.enable(handle_auth_requests=True))

        async def _on_response(event: cdp.network.ResponseReceived) -> None:
            res_type = str(getattr(event, "type_", "") or "").lower()
            if not res_type.endswith("document"):
                return
            resp = getattr(event, "response", None)
            record_cdp_document_response(
                captured,
                status=int(getattr(resp, "status", 0) or 0),
                headers=getattr(resp, "headers", None),
                url=str(getattr(resp, "url", "") or ""),
                loader_id=str(getattr(event, "loader_id", "") or ""),
                frame_id=str(getattr(event, "frame_id", "") or ""),
            )

        async def _on_frame_navigated(event: Any) -> None:
            frame = getattr(event, "frame", None)
            if frame is None:
                return
            raw_type = getattr(event, "type_", None) or getattr(event, "type", None)
            nav_type = str(getattr(raw_type, "value", raw_type) or "")
            record_cdp_frame_navigated(
                captured,
                url=str(getattr(frame, "url", "") or ""),
                loader_id=str(getattr(frame, "loader_id", "") or ""),
                frame_id=str(getattr(frame, "id_", None) or getattr(frame, "id", None) or ""),
                parent_id=str(getattr(frame, "parent_id", "") or ""),
                nav_type=nav_type,
            )

        async def _on_same_doc_nav(event: Any) -> None:
            record_cdp_same_document_nav(
                captured,
                url=str(getattr(event, "url", "") or ""),
                frame_id=str(getattr(event, "frame_id", "") or ""),
            )

        page.add_handler(cdp.network.ResponseReceived, _on_response)
        if hasattr(cdp, "page") and hasattr(cdp.page, "FrameNavigated"):
            page.add_handler(cdp.page.FrameNavigated, _on_frame_navigated)
        if hasattr(cdp, "page") and hasattr(cdp.page, "NavigatedWithinDocument"):
            page.add_handler(cdp.page.NavigatedWithinDocument, _on_same_doc_nav)

        nav_timeout = deadline - time.monotonic()
        if nav_timeout <= 0:
            raise asyncio.TimeoutError("zendriver scrape exceeded timeout_ms before navigation")
        try:
            await asyncio.wait_for(page.get(req.url), timeout=nav_timeout)
        except asyncio.TimeoutError:
            if int(captured["status"]) <= 0:
                raise

        rem_body = deadline - time.monotonic()
        if rem_body > 0:
            try:
                await asyncio.wait_for(page.wait_for("body"), timeout=min(4.0, rem_body))
            except Exception:
                pass

        # Wait briefly for document.readyState === "complete" within remaining budget
        # so SPA hydration settles before reading the initial snapshot.
        reserve_sec = min(2.0, timeout_sec * 0.15)
        ready_deadline = deadline - reserve_sec
        if ready_deadline > time.monotonic():
            await _wait_for_document_ready(
                page,
                deadline=ready_deadline,
                max_wait_sec=2.0,
            )

        snap = await _read_zendriver_snapshot(page, captured, deadline)

        # Bounded challenge-settle loop (up to 12s within timeout_ms).
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            snap["status"],
            snap["headers"],
            snap["title"],
            snap["html"],
            snap["inner_text"] if snap["has_inner_text"] else None,
        ):
            sleep_s = min(1.0, settle_deadline - time.monotonic())
            if sleep_s <= 0:
                break
            await asyncio.sleep(sleep_s)
            snap = await _read_zendriver_snapshot(page, captured, deadline)

        screenshot_bytes, snap = await _capture_zendriver_screenshot_and_sync(
            page, req, captured, snap, deadline
        )

        html_text = str(snap["html"] or "")
        headers_subset = filter_headers_subset(snap["headers"], req.proxy_url)
        content_type = headers_subset.get("content-type", "")
        if not content_type and html_text:
            content_type = "text/html; charset=utf-8"

        final_url = select_cdp_final_url(
            str(snap.get("cap_url") or ""),
            str(snap.get("url") or ""),
            req.url,
        )

        has_inner_text = bool(snap["has_inner_text"])
        if has_inner_text:
            visible_text_sample = str(snap["inner_text"] or "")
            visible_text_chars = int(snap.get("inner_text_len") or len(visible_text_sample))
        else:
            _, visible_text_sample, visible_text_chars = extract_html_metadata_with_count(html_text)

        return ScrapeResult(
            http_status=int(snap["status"]),
            final_url=final_url,
            title=str(snap["title"] or ""),
            content_type=content_type,
            body_bytes=len(html_text.encode("utf-8", errors="replace")),
            visible_text_sample=visible_text_sample,
            visible_text_chars=visible_text_chars,
            visible_text_is_rendered=has_inner_text,
            headers_subset=headers_subset,
            html=html_text,
            screenshot_bytes=screenshot_bytes,
        )
    finally:
        try:
            await browser.stop()
        except Exception:
            pass


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("zendriver", scrape, supports_screenshots=True, tool_version=resolve_package_version("zendriver"))
