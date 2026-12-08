"""Obscura headless Rust browser adapter (supports_screenshots = false)."""

from __future__ import annotations

import os
import subprocess

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    resolve_command_version,
    scrub_proxy_credentials,
    serve_adapter,
)

OBSCURA_BIN = os.environ.get("OBSCURA_BIN", "/usr/local/bin/obscura")


def scrape(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    cmd = [OBSCURA_BIN, "fetch", req.url, "--dump", "html", "--stealth"]
    if req.proxy_url:
        # Permit connecting to an internal Docker egress proxy (e.g. go-engine:8081)
        # which enforces SSRF + blocklist + pinned public IP resolution upstream.
        cmd.extend(["--proxy", req.proxy_url, "--allow-private-network"])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ScrapeResult(
            http_status=0,
            final_url=req.url,
            error_kind="timeout",
            error_message=f"obscura fetch exceeded timeout_ms={req.timeout_ms}",
        )

    raw_out = proc.stdout or b""
    if proc.returncode != 0 and not raw_out:
        raw_err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
        err_msg = scrub_proxy_credentials(
            raw_err or f"obscura exited with code {proc.returncode}",
            req.proxy_url,
        )
        return ScrapeResult(
            http_status=0,
            final_url=req.url,
            error_kind="browser_error",
            error_message=err_msg[:500],
        )

    html_text = raw_out.decode("utf-8", errors="replace")
    # Obscura's --dump html CLI does not emit HTTP status metadata; report 0 (unknown)
    # rather than fabricating 200 on an HTML block/error page.
    return ScrapeResult(
        http_status=0,
        final_url=req.url,
        content_type="text/html; charset=utf-8" if html_text else "",
        body_bytes=len(raw_out),
        headers_subset={"content-type": "text/html; charset=utf-8"} if html_text else {},
        html=html_text,
    )


if __name__ == "__main__":
    serve_adapter(
        "obscura",
        scrape,
        supports_screenshots=False,
        tool_version=resolve_command_version(
            [OBSCURA_BIN, "--version"],
            fallback=os.environ.get("OBSCURA_VERSION", ""),
        ),
    )
