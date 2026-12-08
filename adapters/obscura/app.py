"""Obscura headless Rust browser adapter (supports_screenshots = false)."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from urllib.parse import quote, unquote, urlsplit

from _shared.py_runtime import (
    ScrapeRequest,
    ScrapeResult,
    resolve_command_version,
    scrub_proxy_credentials,
    serve_adapter,
)

OBSCURA_BIN = os.environ.get("OBSCURA_BIN", "/usr/local/bin/obscura")
ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def _parse_allowed_private_proxy_hosts(raw: str | None = None) -> frozenset[str]:
    val = os.environ.get("OBSCURA_ALLOW_PRIVATE_PROXY_HOSTS", "") if raw is None else raw
    hosts = {item.strip().lower().strip("[]") for item in val.split(",") if item.strip()}
    return frozenset(hosts)


def validate_proxy_url(proxy_url: str) -> tuple[str, str]:
    """Strictly validate and canonically rebuild proxy_url before launching Obscura.

    Obscura v0.2.8 silently falls back to a direct connection if its HTTP client
    rejects a malformed proxy URL, so validate scheme, authority, host/IP, port,
    and credentials strictly and rebuild a canonical URL before invoking the binary.
    Returns (canonical_proxy_url, lowercase_hostname).
    """
    raw = proxy_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("proxy_url contains invalid whitespace or control characters")
    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise ValueError("proxy_url could not be parsed") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_PROXY_SCHEMES:
        raise ValueError(f"unsupported proxy_url scheme: {parsed.scheme!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("proxy_url must not contain a path, query, or fragment")

    # Reject ambiguous multiple '@' characters in netloc (e.g. unencoded '@' in password).
    if parsed.netloc.count("@") > 1:
        raise ValueError("proxy_url authority contains multiple '@' separators")

    try:
        raw_host = (parsed.hostname or "").strip().lower()
        port = parsed.port
        username = parsed.username
        password = parsed.password
    except ValueError as exc:
        raise ValueError("proxy_url has invalid authority") from exc

    if not raw_host:
        raise ValueError("proxy_url missing hostname")
    if port is None or port < 1 or port > 65535:
        raise ValueError("proxy_url missing valid port")

    # Validate host as either a literal IPv4/IPv6 address or RFC 1123 hostname.
    try:
        ip_obj = ipaddress.ip_address(raw_host)
        canonical_host = str(ip_obj)
        host_part = f"[{canonical_host}]" if ip_obj.version == 6 else canonical_host
    except ValueError:
        if len(raw_host) > 253 or not _HOSTNAME_RE.match(raw_host):
            raise ValueError("proxy_url contains invalid hostname") from None
        canonical_host = raw_host
        host_part = canonical_host

    userinfo = ""
    if username is not None:
        enc_user = quote(unquote(username), safe="")
        if password is not None:
            enc_pass = quote(unquote(password), safe="")
            userinfo = f"{enc_user}:{enc_pass}@"
        else:
            userinfo = f"{enc_user}@"

    canonical_url = f"{scheme}://{userinfo}{host_part}:{port}"
    return canonical_url, canonical_host


def build_fetch_command(
    req: ScrapeRequest,
    *,
    obscura_bin: str = OBSCURA_BIN,
    allowed_private_proxy_hosts: frozenset[str] | None = None,
) -> list[str]:
    cmd = [obscura_bin, "fetch", req.url, "--dump", "html", "--stealth"]
    if req.proxy_url:
        canonical_proxy, proxy_host = validate_proxy_url(req.proxy_url)
        cmd.extend(["--proxy", canonical_proxy])
        allowed_hosts = (
            _parse_allowed_private_proxy_hosts()
            if allowed_private_proxy_hosts is None
            else allowed_private_proxy_hosts
        )
        # Only permit dialing a private-network proxy when the proxy hostname
        # explicitly matches our configured SSRF-enforcing egress proxy host.
        if proxy_host in allowed_hosts:
            cmd.append("--allow-private-network")
    return cmd


def scrape(req: ScrapeRequest) -> ScrapeResult:
    timeout_sec = max(5.0, req.timeout_ms / 1000.0)
    try:
        cmd = build_fetch_command(req)
    except ValueError as exc:
        return ScrapeResult(
            http_status=0,
            final_url=req.url,
            error_kind="proxy_error",
            error_message=scrub_proxy_credentials(str(exc), req.proxy_url),
        )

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
