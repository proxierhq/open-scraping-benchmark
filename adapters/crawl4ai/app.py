"""Crawl4AI AsyncWebCrawler adapter (UndetectedAdapter + stealth, headed via Xvfb)."""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any

from crawl4ai import AsyncWebCrawler, BrowserConfig, CacheMode, CrawlerRunConfig

try:
    from crawl4ai import UndetectedAdapter
    from crawl4ai.async_crawler_strategy import AsyncPlaywrightCrawlerStrategy
except Exception:
    UndetectedAdapter = None  # type: ignore[assignment]
    AsyncPlaywrightCrawlerStrategy = None  # type: ignore[assignment]

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    ScrapeRequest,
    ScrapeResult,
    _compute_goto_timeout_ms,
    attach_main_frame_response_tracker,
    classify_error_kind,
    extract_html_metadata_with_count,
    filter_headers_subset,
    looks_like_challenge,
    parse_proxy_url,
    read_rendered_snapshot_async,
    resolve_package_version,
    serve_adapter,
)


async def _scrape_async(req: ScrapeRequest) -> ScrapeResult:
    proxy_cfg = parse_proxy_url(req.proxy_url)
    browser_kwargs: dict[str, Any] = {
        "browser_type": "chromium",
        "headless": False,
        "enable_stealth": True,
        "verbose": False,
        "viewport_width": 1280,
        "viewport_height": 720,
        "ignore_https_errors": True,
        "extra_args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if proxy_cfg:
        browser_kwargs["proxy_config"] = proxy_cfg

    timeout_sec = max(0.05, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec

    browser_config = BrowserConfig(**browser_kwargs)
    tracker_holder: dict[str, Any] = {
        "tracker": None,
        "after_goto_snap": None,
        "return_snap": None,
        "return_hook_nav_seq": None,
        "return_hook_url": "",
        "hook_screenshot": None,
        "hook_screenshot_attempted": False,
    }

    async def _snapshot_page_and_tracker(
        page: Any,
        state: dict[str, Any],
        fallback_response: Any = None,
        *,
        retries: int = 2,
    ) -> dict[str, Any] | None:
        if (deadline - time.monotonic()) <= 0.05:
            return None
        for attempt in range(2):
            seq_before = int(state.get("nav_seq") or 0)
            status_before = int(state.get("status") or 0) or int(getattr(fallback_response, "status", 0) or 0)
            raw_h = state.get("headers")
            if not raw_h and fallback_response is not None:
                raw_h = getattr(fallback_response, "headers", None)
            headers_before = dict(raw_h) if isinstance(raw_h, dict) else {}
            tracker_url_before = str(state.get("url") or "")
            try:
                snap = await read_rendered_snapshot_async(page, deadline=deadline, retries=retries)
            except Exception:
                return None
            seq_after = int(state.get("nav_seq") or 0)
            if seq_after != seq_before and attempt == 0 and (deadline - time.monotonic()) > 0.2:
                continue
            return {
                **snap,
                "status": status_before,
                "headers": headers_before,
                "tracker_url": tracker_url_before,
                "nav_seq": seq_before,
                "nav_drifted": seq_after != seq_before,
            }
        return None

    async def _before_goto(page: Any, context: Any, url: str, **kwargs: Any) -> Any:
        tracker_holder["tracker"] = attach_main_frame_response_tracker(page)
        return page

    async def _after_goto(page: Any, context: Any, url: str, response: Any, **kwargs: Any) -> Any:
        state = tracker_holder.get("tracker")
        if state is None:
            return page
        load_timed_out = False
        load_budget_ms = _compute_goto_timeout_ms(deadline, timeout_sec)
        if load_budget_ms > 200 and hasattr(page, "wait_for_load_state"):
            try:
                await page.wait_for_load_state("load", timeout=load_budget_ms)
            except Exception:
                load_timed_out = True
        rem_ms = int((deadline - time.monotonic()) * 1000)
        if not load_timed_out and rem_ms > 1500 and hasattr(page, "wait_for_load_state"):
            try:
                await page.wait_for_load_state("networkidle", timeout=min(3000, max(500, rem_ms // 4)))
            except Exception:
                pass
        snap = await _snapshot_page_and_tracker(page, state, response, retries=3)
        if snap is None:
            return page

        reserve_sec = min(2.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        while time.monotonic() < settle_deadline and looks_like_challenge(
            snap["status"],
            snap["headers"],
            snap["title"],
            snap["html"],
            snap["inner_text"] if snap["has_inner_text"] else None,
        ):
            prev_seq = int(state.get("nav_seq") or 0)
            step_ms = min(1000, int((settle_deadline - time.monotonic()) * 1000))
            if step_ms <= 0:
                break
            try:
                await page.wait_for_timeout(step_ms)
            except Exception:
                await asyncio.sleep(step_ms / 1000.0)
            if int(state.get("nav_seq") or 0) > prev_seq:
                load_rem = int((settle_deadline - time.monotonic()) * 1000)
                if load_rem > 300:
                    try:
                        await page.wait_for_load_state("load", timeout=min(3000, load_rem))
                    except Exception:
                        pass
            next_snap = await _snapshot_page_and_tracker(page, state, response, retries=3)
            if next_snap is not None:
                snap = next_snap

        tracker_holder["after_goto_snap"] = snap
        return page

    async def _before_return_html(page: Any, context: Any = None, **kwargs: Any) -> Any:
        state = tracker_holder.get("tracker")
        if state is None:
            return page
        tracker_holder["return_hook_nav_seq"] = int(state.get("nav_seq") or 0)
        tracker_holder["return_hook_url"] = str(state.get("url") or "")
        snap = await _snapshot_page_and_tracker(page, state, retries=2)
        if snap is not None:
            tracker_holder["return_snap"] = snap
            tracker_holder["return_hook_nav_seq"] = int(snap.get("nav_seq") or 0)
            tracker_holder["return_hook_url"] = str(snap.get("url") or snap.get("tracker_url") or "")

        # Capture the screenshot inside before_return_html with a bounded timeout so
        # slow web fonts (document.fonts.ready) can never stall Crawl4AI's outer
        # arun() timeout and discard an already-captured DOM.
        if req.capture_screenshot and callable(getattr(page, "screenshot", None)):
            tracker_holder["hook_screenshot_attempted"] = True
            rem_ms = int((deadline - time.monotonic()) * 1000)
            shot_ms = min(3500, rem_ms - 250)
            if shot_ms > 200:
                seq_before = int(state.get("nav_seq") or 0)
                url_before = str(getattr(page, "url", "") or "")
                try:
                    raw_shot = await asyncio.wait_for(
                        page.screenshot(
                            type="png",
                            full_page=False,
                            timeout=shot_ms,
                        ),
                        timeout=(shot_ms / 1000.0) + 0.15,
                    )
                    seq_after = int(state.get("nav_seq") or 0)
                    url_after = str(getattr(page, "url", "") or "")
                    url_changed = bool(
                        url_before
                        and url_before != "about:blank"
                        and url_after
                        and url_after != "about:blank"
                        and url_after != url_before
                    )
                    if isinstance(raw_shot, (bytes, bytearray)) and raw_shot and seq_after == seq_before and not url_changed:
                        tracker_holder["hook_screenshot"] = bytes(raw_shot)
                    else:
                        tracker_holder["hook_screenshot"] = None
                except Exception:
                    tracker_holder["hook_screenshot"] = None
        return page

    if UndetectedAdapter is not None and AsyncPlaywrightCrawlerStrategy is not None:
        crawler_strategy = AsyncPlaywrightCrawlerStrategy(
            browser_config=browser_config,
            browser_adapter=UndetectedAdapter(),
        )
        crawler = AsyncWebCrawler(crawler_strategy=crawler_strategy, config=browser_config)
    else:
        crawler = AsyncWebCrawler(config=browser_config)
    result: Any = None
    arun_timed_out = False
    try:
        strategy = getattr(crawler, "crawler_strategy", None)
        if strategy is not None and hasattr(strategy, "set_hook"):
            strategy.set_hook("before_goto", _before_goto)
            strategy.set_hook("after_goto", _after_goto)
            try:
                strategy.set_hook("before_return_html", _before_return_html)
            except Exception:
                pass

        rem_start = deadline - time.monotonic()
        if rem_start <= 0:
            raise asyncio.TimeoutError("crawl4ai scrape exceeded timeout_ms")
        await asyncio.wait_for(crawler.start(), timeout=rem_start)
        rem_arun = deadline - time.monotonic()
        nav_timeout_ms = _compute_goto_timeout_ms(deadline, timeout_sec)
        if rem_arun <= 0 or nav_timeout_ms <= 0:
            raise asyncio.TimeoutError("crawl4ai scrape exceeded timeout_ms")
        delay_return_sec = min(0.5, max(0.0, rem_arun * 0.1)) if rem_arun > 1.0 else 0.0
        run_config = CrawlerRunConfig(
            cache_mode=CacheMode.BYPASS,
            wait_until="domcontentloaded",
            page_timeout=nav_timeout_ms,
            delay_before_return_html=delay_return_sec,
            screenshot=False,
            verbose=False,
        )
        try:
            result = await asyncio.wait_for(
                crawler.arun(url=req.url, config=run_config),
                timeout=rem_arun,
            )
        except asyncio.TimeoutError:
            arun_timed_out = True
            has_rescued_snap = any(
                isinstance(s, dict) and (bool(str(s.get("html") or "").strip()) or int(s.get("status") or 0) > 0)
                for s in (tracker_holder.get("return_snap"), tracker_holder.get("after_goto_snap"))
            )
            if not has_rescued_snap:
                raise
        if not arun_timed_out and time.monotonic() > deadline:
            has_rescued_snap = any(
                isinstance(s, dict) and (bool(str(s.get("html") or "").strip()) or int(s.get("status") or 0) > 0)
                for s in (tracker_holder.get("return_snap"), tracker_holder.get("after_goto_snap"))
            )
            if not has_rescued_snap:
                raise asyncio.TimeoutError("crawl4ai scrape exceeded timeout_ms")
    finally:
        try:
            await crawler.close()
        except Exception:
            pass

    tracker = tracker_holder.get("tracker") or {}
    return_snap = tracker_holder.get("return_snap")
    after_goto_snap = tracker_holder.get("after_goto_snap")
    return_hook_nav_seq = tracker_holder.get("return_hook_nav_seq")
    return_hook_url = str(tracker_holder.get("return_hook_url") or "")
    tracker_nav_seq = int(tracker.get("nav_seq") or 0)
    tracker_url = str(tracker.get("url") or "")

    result_html = str(getattr(result, "html", "") or "")
    metadata = getattr(result, "metadata", None) or {}
    result_final_url = str(getattr(result, "redirected_url", "") or getattr(result, "url", "") or "")

    # Crawl4AI invokes before_return_html BEFORE page.content() and take_screenshot().
    # Verify that neither tracker nav_seq nor the landed URL advanced after
    # before_return_html; if a navigation occurred during take_screenshot(), drop the
    # mismatched screenshot so pre-navigation DOM/metadata is never paired with a
    # post-navigation screenshot.
    active_snap: dict[str, Any] | None = None
    snap_is_return = False
    drop_screenshot = False

    if isinstance(return_snap, dict):
        snap_seq = int(return_snap.get("nav_seq") or 0)
        snap_url = str(return_snap.get("url") or "")
        snap_tracker_url = str(return_snap.get("tracker_url") or "")
        seq_advanced = tracker_nav_seq != snap_seq or bool(return_snap.get("nav_drifted"))
        tracker_url_advanced = bool(
            tracker_url
            and tracker_url != "about:blank"
            and snap_tracker_url
            and snap_tracker_url != "about:blank"
            and tracker_url != snap_tracker_url
        )
        result_url_advanced = bool(
            result_final_url
            and result_final_url != "about:blank"
            and snap_url
            and snap_url != "about:blank"
            and result_final_url != snap_url
        )
        if seq_advanced or tracker_url_advanced or result_url_advanced:
            drop_screenshot = True
        if not bool(return_snap.get("nav_drifted")):
            active_snap = return_snap
            snap_is_return = True
    elif return_hook_nav_seq is not None:
        if tracker_nav_seq != int(return_hook_nav_seq):
            drop_screenshot = True
        elif (
            return_hook_url
            and tracker_url
            and tracker_url != "about:blank"
            and tracker_url != return_hook_url
        ):
            drop_screenshot = True
        elif (
            return_hook_url
            and result_final_url
            and result_final_url != "about:blank"
            and result_final_url != return_hook_url
        ):
            drop_screenshot = True

    if (
        active_snap is None
        and isinstance(after_goto_snap, dict)
        and not bool(after_goto_snap.get("nav_drifted"))
        and int(after_goto_snap.get("nav_seq") or 0) == tracker_nav_seq
    ):
        active_snap = after_goto_snap

    if active_snap is not None and snap_is_return:
        final_status = int(active_snap.get("status") or 0) or int(getattr(result, "status_code", 0) or 0)
        raw_headers = active_snap.get("headers") or getattr(result, "response_headers", None) or {}
        html_text = str(active_snap.get("html") or "") or result_html
        title = str(active_snap.get("title") or "") or str(metadata.get("title", "") or "")
        final_url = str(
            active_snap.get("url")
            or active_snap.get("tracker_url")
            or getattr(result, "redirected_url", "")
            or getattr(result, "url", "")
            or req.url
        )
        has_inner_text = bool(active_snap.get("has_inner_text", False))
        if has_inner_text:
            visible_text_sample = str(active_snap.get("inner_text") or "")
            visible_text_chars = int(active_snap.get("inner_text_len") or len(visible_text_sample))
        else:
            _, visible_text_sample, visible_text_chars = extract_html_metadata_with_count(html_text)
    else:
        final_status = int(tracker.get("status") or 0) or int(getattr(result, "status_code", 0) or 0)
        raw_headers = tracker.get("headers") or getattr(result, "response_headers", None) or {}
        html_text = result_html or (str(active_snap.get("html") or "") if active_snap else "")
        title = str(metadata.get("title", "") or "") or (str(active_snap.get("title") or "") if active_snap else "")
        final_url = str(
            getattr(result, "redirected_url", "")
            or tracker.get("url")
            or getattr(result, "url", "")
            or req.url
        )
        # If only after_goto ran (before delay_before_return_html), use its rendered
        # innerText when non-empty or when the DOM did not change during the delay.
        if (
            active_snap is not None
            and bool(active_snap.get("has_inner_text", False))
            and (bool(active_snap.get("inner_text")) or html_text == str(active_snap.get("html") or ""))
        ):
            has_inner_text = True
            visible_text_sample = str(active_snap.get("inner_text") or "")
            visible_text_chars = int(active_snap.get("inner_text_len") or len(visible_text_sample))
        else:
            has_inner_text = False
            _, visible_text_sample, visible_text_chars = extract_html_metadata_with_count(html_text)

    headers_subset = filter_headers_subset(raw_headers, req.proxy_url)

    screenshot_bytes: bytes | None = None
    if req.capture_screenshot and not drop_screenshot:
        if tracker_holder.get("hook_screenshot_attempted"):
            hook_shot = tracker_holder.get("hook_screenshot")
            if isinstance(hook_shot, (bytes, bytearray)) and hook_shot:
                screenshot_bytes = bytes(hook_shot)
        elif result is not None and getattr(result, "screenshot", None):
            try:
                screenshot_bytes = base64.b64decode(result.screenshot)
            except Exception:
                screenshot_bytes = None

    # Crawl4AI sets success=False when its built-in anti-bot heuristic sees a 403/429/WAF page
    # even though the HTTP response and HTML were cleanly captured. Always hand captured HTTP
    # responses/HTML to the benchmark verdict engine instead of reporting a harness scrape_error.
    if result is not None and not getattr(result, "success", False) and final_status <= 0 and not html_text.strip():
        err_msg = str(getattr(result, "error_message", "") or "crawl4ai scrape failed")
        err_kind = classify_error_kind(RuntimeError(err_msg))
        return ScrapeResult(
            http_status=0,
            final_url=final_url,
            error_kind=err_kind,
            error_message=err_msg,
        )

    return ScrapeResult(
        http_status=final_status,
        final_url=final_url,
        title=title,
        content_type=headers_subset.get("content-type", ""),
        body_bytes=len(html_text.encode("utf-8", errors="replace")),
        visible_text_sample=visible_text_sample,
        visible_text_chars=visible_text_chars,
        visible_text_is_rendered=has_inner_text,
        headers_subset=headers_subset,
        html=html_text,
        screenshot_bytes=screenshot_bytes,
    )


def scrape(req: ScrapeRequest) -> ScrapeResult:
    return asyncio.run(_scrape_async(req))


if __name__ == "__main__":
    serve_adapter("crawl4ai", scrape, supports_screenshots=True, tool_version=resolve_package_version("crawl4ai"))
