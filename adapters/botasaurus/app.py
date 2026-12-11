"""Botasaurus browser adapter (headed via Xvfb)."""

from __future__ import annotations

import inspect
import os
import sys
import tempfile
import threading
import time
from typing import Any

from botasaurus_driver import Driver

from _shared.py_runtime import (
    CHALLENGE_SETTLE_MAX_SEC,
    RENDERED_SNAPSHOT_CDP_JS,
    ScrapeRequest,
    ScrapeResult,
    extract_html_metadata_with_count,
    filter_headers_subset,
    init_cdp_nav_state,
    is_navigation_in_flight_error,
    is_timeout_error,
    looks_like_challenge,
    parse_rendered_snapshot_payload,
    record_cdp_document_response,
    record_cdp_frame_navigated,
    record_cdp_same_document_nav,
    resolve_package_version,
    run_scrape_in_subprocess,
    run_worker_cli,
    select_cdp_final_url,
    serve_adapter,
)


class _BypassStopped(Exception):
    """Raised when the bounded Cloudflare bypass runs out of scrape budget."""


class _DriverBusyTimeoutError(TimeoutError):
    """Raised when a driver call stayed blocked in a background thread past its budget."""


_WORKER_DRIVER_BUSY = False


class _BypassGuard:
    """Proxy around Driver that aborts any further driver calls once stopped."""

    def __init__(self, driver: Any) -> None:
        self._driver = driver
        self._stopped = threading.Event()

    def stop(self) -> None:
        self._stopped.set()

    def __getattr__(self, name: str) -> Any:
        if self._stopped.is_set():
            raise _BypassStopped("botasaurus cloudflare bypass stopped at deadline")
        return getattr(self._driver, name)


def _run_bounded_cloudflare_bypass(driver: Any, settle_deadline: float) -> bool:
    """Run Botasaurus's documented Cloudflare detector/solver strictly within settle_deadline.

    Returns True when the worker thread exited cleanly (driver is safe for exclusive
    caller access), or False if the worker thread is still alive after stop + join.
    """
    total_rem = settle_deadline - time.monotonic()
    if total_rem < 1.5:
        return True
    try:
        from botasaurus_driver.solve_cloudflare_captcha import bypass_if_detected
    except Exception:
        return True

    guard = _BypassGuard(driver)
    done = threading.Event()

    def _worker() -> None:
        try:
            bypass_if_detected(guard)
        except Exception:
            pass
        finally:
            done.set()

    # Reserve up to 2.0s inside settle_deadline for graceful stop + join so the
    # bypass never consumes the post-settle screenshot/capture reserve.
    stop_reserve = min(2.0, max(0.3, total_rem * 0.25))
    run_budget = max(0.2, total_rem - stop_reserve)
    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    if done.wait(timeout=run_budget):
        return True
    guard.stop()
    join_budget = max(0.0, settle_deadline - time.monotonic())
    if join_budget > 0:
        thread.join(timeout=join_budget)
    return not thread.is_alive()


def _eval_botasaurus_snapshot_js(driver: Any, rem_sec: float) -> Any:
    """Evaluate RENDERED_SNAPSHOT_CDP_JS bounded by remaining deadline budget.

    Prefers native CDP Runtime.evaluate(timeout=...) when available (since
    botasaurus_driver.Driver.run_js uses a long internal socket wait), and falls
    back to driver.run_js(..., timeout=...) when accepted or plain driver.run_js.
    """
    budget_sec = min(4.0, rem_sec)
    if budget_sec <= 0.05:
        raise TimeoutError("botasaurus snapshot exceeded scrape deadline")

    # Prefer driver.run_js(..., timeout=budget_sec) when supported so both JS execution
    # and the underlying CDP transport wait stay strictly bounded within budget_sec.
    # (Botasaurus 4.0.101's run_cdp_command leaves the transport wait on its 200s default.)
    run_js = getattr(driver, "run_js", None)
    script = f"return {RENDERED_SNAPSHOT_CDP_JS};"
    if callable(run_js):
        accepts_timeout = False
        try:
            sig = inspect.signature(run_js)
            params = sig.parameters
            accepts_timeout = "timeout" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
        except (TypeError, ValueError):
            accepts_timeout = False
        if accepts_timeout:
            try:
                return run_js(script, timeout=budget_sec)
            except TypeError:
                pass
        else:
            return run_js(script)

    if hasattr(driver, "run_cdp_command") and callable(getattr(driver, "run_cdp_command", None)):
        try:
            from botasaurus_driver import cdp as b_cdp  # type: ignore

            rt = getattr(b_cdp, "runtime", None)
            eval_fn = getattr(rt, "evaluate", None)
            if callable(eval_fn):
                timeout_arg: Any = budget_sec * 1000.0
                time_delta_cls = getattr(rt, "TimeDelta", None)
                if callable(time_delta_cls):
                    timeout_arg = time_delta_cls(timeout_arg)
                cdp_res = driver.run_cdp_command(
                    eval_fn(
                        expression=RENDERED_SNAPSHOT_CDP_JS,
                        return_by_value=True,
                        timeout=timeout_arg,
                    )
                )
                if isinstance(cdp_res, tuple) and cdp_res:
                    remote_obj = cdp_res[0]
                    exc_details = cdp_res[1] if len(cdp_res) > 1 else None
                    if exc_details is not None:
                        raise RuntimeError(f"botasaurus CDP Runtime.evaluate exception: {exc_details}")
                    return getattr(remote_obj, "value", None)
                if isinstance(cdp_res, dict):
                    return (cdp_res.get("result") or {}).get("value")
                return getattr(cdp_res, "value", cdp_res)
        except Exception as exc:
            if is_navigation_in_flight_error(exc) or is_timeout_error(exc):
                raise

    return None


def _read_botasaurus_snapshot(
    driver: Any,
    captured: dict[str, Any],
    deadline: float,
    *,
    allow_unbounded_fallback: bool = True,
    hard_bound: bool = False,
) -> dict[str, Any]:
    """Read an atomic single-eval JS snapshot paired with main-frame status/headers."""
    for attempt in range(2):
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            break
        nav_seq_before = int(captured.get("nav_seq") or 0)
        status_before = int(captured.get("status") or 0)
        headers_before = dict(captured.get("headers") or {})
        cap_url_before = str(captured.get("url") or "").strip()
        if not captured.get("frame_navigated_seen") and not cap_url_before.lower().startswith("chrome-error://"):
            target_url = str(
                getattr(getattr(getattr(driver, "_tab", None), "target", None), "url", "")
                or ""
            ).strip()
            if target_url.lower().startswith("chrome-error://"):
                cap_url_before = target_url
                status_before = 0
                headers_before = {}
            elif (
                not hard_bound
                and allow_unbounded_fallback
                and status_before <= 0
                and hasattr(driver, "run_cdp_command")
                and (deadline - time.monotonic()) > 0.3
            ):
                try:
                    from botasaurus_driver import cdp as b_cdp  # type: ignore

                    tree = driver.run_cdp_command(b_cdp.page.get_frame_tree())
                    frame_url = str(getattr(getattr(tree, "frame", None), "url", "") or "").strip()
                    if frame_url.lower().startswith("chrome-error://"):
                        cap_url_before = frame_url
                        status_before = 0
                        headers_before = {}
                except Exception:
                    pass

        parsed: dict[str, Any] | None = None
        if (
            (hasattr(driver, "run_cdp_command") and callable(getattr(driver, "run_cdp_command", None)))
            or (hasattr(driver, "run_js") and callable(getattr(driver, "run_js", None)))
        ):
            try:
                if hard_bound:
                    done = threading.Event()
                    outcome: dict[str, Any] = {}

                    def _eval_worker() -> None:
                        try:
                            outcome["value"] = _eval_botasaurus_snapshot_js(driver, rem)
                        except BaseException as exc:
                            outcome["error"] = exc
                        finally:
                            done.set()

                    worker = threading.Thread(target=_eval_worker, daemon=True)
                    worker.start()
                    wait_sec = max(0.0, deadline - time.monotonic())
                    if not done.wait(timeout=wait_sec):
                        raise _DriverBusyTimeoutError("botasaurus settle snapshot exceeded settle_deadline")
                    if "error" in outcome:
                        raise outcome["error"]
                    raw = outcome.get("value")
                else:
                    raw = _eval_botasaurus_snapshot_js(driver, rem)
                parsed = parse_rendered_snapshot_payload(raw)
            except _DriverBusyTimeoutError:
                raise
            except Exception as exc:
                if attempt == 0 and is_navigation_in_flight_error(exc) and (deadline - time.monotonic()) > 0.3:
                    sleep_s = min(0.25, deadline - time.monotonic())
                    if sleep_s > 0:
                        time.sleep(sleep_s)
                    continue
                parsed = None

        if parsed is None:
            if not allow_unbounded_fallback:
                break
            html_val = ""
            for _ in range(2):
                if (deadline - time.monotonic()) <= 0.05:
                    break
                try:
                    html_val = str(driver.page_html or "")
                    break
                except Exception:
                    sleep_s = min(0.25, deadline - time.monotonic())
                    if sleep_s > 0.05:
                        time.sleep(sleep_s)
                    else:
                        break
            url_val = ""
            if (deadline - time.monotonic()) > 0.05:
                try:
                    url_val = str(getattr(driver, "current_url", "") or "").strip()
                    if url_val.lower().startswith("chrome-error://"):
                        url_val = ""
                except Exception:
                    url_val = ""
            title_val = ""
            if (deadline - time.monotonic()) > 0.05:
                try:
                    title_val = str(getattr(driver, "title", "") or "")
                except Exception:
                    title_val = ""
            parsed = {
                "html": html_val,
                "inner_text": "",
                "inner_text_len": 0,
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
            "nav_drifted": nav_seq_after != nav_seq_before,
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
        "nav_drifted": False,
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
    pre_shot_nav_seq = int(snap.get("nav_seq") or 0)
    pre_shot_url = str(snap.get("url") or "")
    pre_shot_cap_url = str(snap.get("cap_url") or "")
    screenshot_bytes: bytes | None = None
    screenshot_attempted = False
    screenshot_retried = False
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
                    screenshot_retried = True
                    sleep_s = min(0.4, deadline - time.monotonic() - 0.2)
                    if sleep_s > 0:
                        time.sleep(sleep_s)
                    continue
                screenshot_bytes = None
                break
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass

    seq_after_shot = int(captured.get("nav_seq") or 0)
    cap_url_after_shot = str(captured.get("url") or "")
    nav_shifted = seq_after_shot != pre_shot_nav_seq
    cap_url_shifted = bool(
        cap_url_after_shot
        and cap_url_after_shot != "about:blank"
        and cap_url_after_shot != (pre_shot_cap_url or pre_shot_url)
    )

    # Check remaining budget BEFORE accessing driver.current_url (which runs a live CDP eval).
    url_after_shot = ""
    if (deadline - time.monotonic()) > 0.15:
        try:
            url_after_shot = str(getattr(driver, "current_url", "") or "")
        except Exception:
            url_after_shot = ""
    url_shifted = cap_url_shifted or bool(
        url_after_shot and url_after_shot != "about:blank" and url_after_shot != pre_shot_url
    )
    shot_drifted = nav_shifted or url_shifted or screenshot_retried
    post_sync_ok = False
    url_changed_during_refresh = False

    if (screenshot_attempted or nav_shifted or url_shifted) and (deadline - time.monotonic()) > 0.15:
        refresh_seq_before = int(captured.get("nav_seq") or 0)
        try:
            post_snap = _read_botasaurus_snapshot(driver, captured, deadline)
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
        if url_changed_during_refresh or (shot_drifted and not post_sync_ok):
            screenshot_bytes = None
        elif int(snap.get("nav_seq") or 0) != seq_after_shot:
            screenshot_bytes = None
    return screenshot_bytes, snap


def _scrape_in_worker(req: ScrapeRequest) -> ScrapeResult:
    global _WORKER_DRIVER_BUSY
    _WORKER_DRIVER_BUSY = False
    driver_kwargs: dict[str, Any] = {
        "headless": False,
        "window_size": (1280, 720),
        "arguments": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if req.proxy_url:
        driver_kwargs["proxy"] = req.proxy_url

    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    deadline = time.monotonic() + timeout_sec
    captured = init_cdp_nav_state()

    driver = Driver(**driver_kwargs)
    driver_busy = False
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
                record_cdp_document_response(
                    captured,
                    status=int(getattr(response, "status", 0) or 0),
                    headers=getattr(response, "headers", None),
                    url=str(getattr(response, "url", "") or ""),
                    loader_id=str(getattr(event, "loader_id", "") or ""),
                    frame_id=str(getattr(event, "frame_id", "") or ""),
                )

            try:
                driver.after_response_received(_on_response)
            except Exception:
                pass

        tab = getattr(driver, "_tab", None)
        if tab is not None and hasattr(tab, "add_handler"):
            try:
                from botasaurus_driver import cdp as b_cdp  # type: ignore

                if hasattr(driver, "run_cdp_command") and hasattr(b_cdp, "page") and hasattr(b_cdp.page, "enable"):
                    try:
                        driver.run_cdp_command(b_cdp.page.enable())
                    except Exception:
                        pass

                def _on_frame_navigated(event: Any) -> None:
                    try:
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
                    except Exception:
                        pass

                def _on_same_doc_nav(event: Any) -> None:
                    try:
                        record_cdp_same_document_nav(
                            captured,
                            url=str(getattr(event, "url", "") or ""),
                            frame_id=str(getattr(event, "frame_id", "") or ""),
                        )
                    except Exception:
                        pass

                if hasattr(b_cdp, "page") and hasattr(b_cdp.page, "FrameNavigated"):
                    tab.add_handler(b_cdp.page.FrameNavigated, _on_frame_navigated)
                if hasattr(b_cdp, "page") and hasattr(b_cdp.page, "NavigatedWithinDocument"):
                    tab.add_handler(b_cdp.page.NavigatedWithinDocument, _on_same_doc_nav)
            except Exception:
                pass

        nav_timeout = deadline - time.monotonic()
        if nav_timeout <= 0:
            raise TimeoutError("botasaurus scrape exceeded timeout_ms before navigation")
        nav_fn = getattr(driver, "google_get", None)
        try:
            if callable(nav_fn):
                nav_fn(req.url, bypass_cloudflare=False, timeout=nav_timeout)
            else:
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

        # Share ONE bounded challenge-settle budget across Botasaurus's Cloudflare bypass
        # and the JS challenge settle loop. Never touch `driver` concurrently if the
        # background bypass worker did not exit cleanly before its deadline.
        reserve_sec = min(3.0, timeout_sec * 0.15)
        settle_deadline = min(deadline - reserve_sec, time.monotonic() + CHALLENGE_SETTLE_MAX_SEC)
        needs_bypass = (
            looks_like_challenge(
                snap["status"],
                snap["headers"],
                snap["title"],
                snap["html"],
                snap["inner_text"] if snap["has_inner_text"] else None,
            )
            or int(snap["status"]) in (403, 429, 503)
            or (snap["has_inner_text"] and len(str(snap["inner_text"] or "")) < 500)
        )
        if needs_bypass and time.monotonic() < settle_deadline:
            if not _run_bounded_cloudflare_bypass(driver, settle_deadline):
                driver_busy = True
                raise TimeoutError("botasaurus cloudflare bypass exceeded scrape deadline")
            if time.monotonic() < settle_deadline - 0.1:
                try:
                    next_snap = _read_botasaurus_snapshot(
                        driver,
                        captured,
                        settle_deadline,
                        allow_unbounded_fallback=False,
                        hard_bound=True,
                    )
                except _DriverBusyTimeoutError:
                    driver_busy = True
                    raise
                if next_snap.get("html") or next_snap.get("has_inner_text"):
                    snap = next_snap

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
            time.sleep(sleep_s)
            if time.monotonic() >= settle_deadline - 0.05:
                break
            try:
                next_snap = _read_botasaurus_snapshot(
                    driver,
                    captured,
                    settle_deadline,
                    allow_unbounded_fallback=False,
                    hard_bound=True,
                )
            except _DriverBusyTimeoutError:
                driver_busy = True
                raise
            if next_snap.get("html") or next_snap.get("has_inner_text"):
                snap = next_snap

        screenshot_bytes, snap = _capture_botasaurus_screenshot_and_sync(
            driver, req, captured, snap, deadline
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
        if driver_busy:
            _WORKER_DRIVER_BUSY = True
        else:
            try:
                driver.close()
            except Exception:
                pass


def scrape(req: ScrapeRequest) -> ScrapeResult:
    # Run each Botasaurus scrape in an isolated session process group so if a
    # Cloudflare bypass thread stays blocked past settle_deadline, the parent
    # terminates the entire process group without racing driver.close().
    return run_scrape_in_subprocess(
        os.path.abspath(__file__),
        req,
        adapter_slug="botasaurus",
        grace_sec=8.0,
    )


if __name__ == "__main__":
    if "--worker" in sys.argv:
        rc = run_worker_cli(_scrape_in_worker)
        if _WORKER_DRIVER_BUSY:
            # Skip Botasaurus's atexit browser cleanup when a background driver call
            # is still blocked so we never race driver.close(); the parent supervisor
            # terminates the entire process group immediately after worker exit.
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(rc)
        raise SystemExit(rc)
    serve_adapter("botasaurus", scrape, supports_screenshots=True, tool_version=resolve_package_version("botasaurus-driver"))
