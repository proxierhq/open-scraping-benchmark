//! Native Rust wreq HTTP adapter (Chrome TLS/HTTP2 impersonation default).
//!
//! Implements the uniform adapter HTTP contract:
//!   - GET  /healthz -> 200 {"status": "ok", "adapter": "wreq", "supports_screenshots": false, "tool_version": "..."}
//!   - POST /scrape  -> 200 ScrapeResponse JSON
//!
//! Guarantees:
//!   - Concurrency = 1 active scrape attempt per container (strict async mutex)
//!   - Periodic Linux cgroup v2 peak memory sampling (~25ms) pinned to a single scope
//!   - Fail-closed proxy routing (invalid proxy_url returns proxy_error; never falls back to direct egress)
//!   - Zero proxy credential echoing in errors, final_url, or headers_subset
//!   - HTML <title> + visible text extraction and allowlisted response headers

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::error::Error as StdError;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use encoding_rs::Encoding;
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use url::Url;
use wreq::header::HeaderMap;
use wreq::{Client, Proxy, redirect};
use wreq_util::Emulation;

const ADAPTER_SLUG: &str = "wreq";
const WREQ_TOOL_VERSION: &str = env!("WREQ_TOOL_VERSION");
const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8090";
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_SAMPLE_INTERVAL: Duration = Duration::from_millis(25);
const MAX_REQUEST_BODY_BYTES: usize = 1 * 1024 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_REDIRECT_HOPS: usize = 10;
const DEFAULT_VISIBLE_TEXT_CHARS: usize = 4_000;
const MAX_TITLE_CHARS: usize = 500;
const MAX_HEADER_VALUE_CHARS: usize = 512;
const DEFAULT_MEMORY_SCOPE: &str = "container_cgroup";
const PROCESS_FALLBACK_SCOPE: &str = "process_fallback";

const DEFAULT_CGROUP_PATHS: &[&str] = &[
    "/sys/fs/cgroup/memory.current",
    "/sys/fs/cgroup/memory/memory.usage_in_bytes",
];

const ALLOWED_HEADERS: &[&str] = &[
    "content-type",
    "server",
    "cf-ray",
    "cf-mitigated",
    "x-datadome",
    "x-kpsdk-ct",
    "x-amzn-waf-action",
    "x-amzn-errortype",
    "x-px-blocked",
    "x-px-captcha",
    "x-iinfo",
    "x-frame-options",
    "location",
];

const ALLOWED_HEADER_PREFIXES: &[&str] = &["x-kpsdk-"];
const IGNORED_RAW_HTML_TAGS: &[&str] = &[
    "script",
    "style",
    "noscript",
    "iframe",
    "noembed",
    "noframes",
];
const DEADLINE_CHECK_STRIDE_BYTES: usize = 4_096;
const DECODE_CHUNK_BYTES: usize = 64 * 1024;

static URL_CREDENTIALS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)((?:https?|socks[45][ah]?)://)([^/\s@]+)@")
        .expect("URL_CREDENTIALS_RE must compile")
});

static WHITESPACE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("WHITESPACE_RE must compile"));

#[derive(Clone)]
struct AppState {
    scrape_lock: Arc<Mutex<()>>,
    cgroup_paths: Vec<PathBuf>,
    sample_interval: Duration,
}

impl AppState {
    fn new(cgroup_paths: Vec<PathBuf>, sample_interval: Duration) -> Self {
        Self {
            scrape_lock: Arc::new(Mutex::new(())),
            cgroup_paths,
            sample_interval,
        }
    }
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    adapter: &'static str,
    supports_screenshots: bool,
    tool_version: &'static str,
}

#[derive(Debug, Deserialize)]
struct ScrapeRequest {
    #[serde(default)]
    url: String,
    #[serde(default)]
    proxy_url: String,
    #[serde(default)]
    timeout_ms: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    capture_screenshot: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct ScrapeResponse {
    http_status: u16,
    final_url: String,
    title: String,
    content_type: String,
    body_bytes: usize,
    visible_text_sample: String,
    headers_subset: BTreeMap<String, String>,
    timing_ms: u64,
    peak_memory_mb: f64,
    memory_scope: String,
    error_kind: String,
    error_message: String,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

struct ScrapeOutcome {
    http_status: u16,
    final_url: String,
    title: String,
    content_type: String,
    body_bytes: usize,
    visible_text_sample: String,
    headers_subset: BTreeMap<String, String>,
    error_kind: String,
    error_message: String,
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn collapse_whitespace(s: &str) -> String {
    WHITESPACE_RE.replace_all(s, " ").trim().to_string()
}

fn parse_bind_addr(raw: Option<&str>) -> Result<SocketAddr, String> {
    let addr = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_BIND_ADDR);

    let normalized = if let Some(port) = addr.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        addr.to_string()
    };

    normalized
        .parse::<SocketAddr>()
        .map_err(|err| format!("invalid bind address {addr:?}: {err}"))
}

fn validate_target_url(raw: &str) -> Result<String, String> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return Err("valid http or https url is required".to_string());
    }
    let parsed = Url::parse(cleaned)
        .map_err(|_| "valid http or https url is required".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err("valid http or https url is required".to_string());
    }
    Ok(cleaned.to_string())
}

fn validate_proxy_url(raw: &str) -> Result<Option<String>, String> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return Ok(None);
    }
    if cleaned.chars().any(char::is_whitespace) {
        return Err("invalid proxy_url: contains whitespace".to_string());
    }
    let parsed = Url::parse(cleaned)
        .map_err(|err| format!("invalid proxy_url: {err}"))?;
    let scheme = parsed.scheme();
    if !matches!(
        scheme,
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) {
        return Err(format!("invalid proxy_url: unsupported scheme {scheme:?}"));
    }
    if parsed.host_str().map(str::is_empty).unwrap_or(true) {
        return Err("invalid proxy_url: missing host".to_string());
    }
    // Return the canonicalized URL (lowercase scheme) so wreq's scheme matcher
    // never drops mixed-case/uppercase SOCKS or HTTP proxy URLs and fails open.
    Ok(Some(parsed.to_string()))
}

fn collect_proxy_secret_bytes(proxy_url: &str) -> Vec<Vec<u8>> {
    let cleaned_proxy = proxy_url.trim();
    if cleaned_proxy.is_empty() {
        return Vec::new();
    }

    let mut candidates: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut add_raw = |raw: &str| {
        if raw.is_empty() {
            return;
        }
        candidates.insert(raw.as_bytes().to_vec());
        let decoded_bytes: Vec<u8> = percent_decode_str(raw).collect();
        if !decoded_bytes.is_empty() {
            candidates.insert(decoded_bytes.clone());
        }
        let decoded_str = String::from_utf8_lossy(&decoded_bytes);
        if !decoded_str.is_empty() {
            candidates.insert(decoded_str.as_bytes().to_vec());
            let collapsed = collapse_whitespace(&decoded_str);
            if !collapsed.is_empty() {
                candidates.insert(collapsed.into_bytes());
            }
        }
    };

    if let Some((_, after_scheme)) = cleaned_proxy.split_once("://") {
        let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            add_raw(userinfo);
            if let Some((raw_u, raw_p)) = userinfo.split_once(':') {
                add_raw(raw_u);
                add_raw(raw_p);
            }
        }
    }

    if let Ok(parsed) = Url::parse(cleaned_proxy) {
        add_raw(parsed.username());
        if let Some(pass) = parsed.password() {
            add_raw(pass);
        }
    }

    let mut ordered: Vec<Vec<u8>> = candidates
        .into_iter()
        .filter(|secret| !secret.is_empty())
        .collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    ordered
}

fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if i + needle.len() <= haystack.len() && &haystack[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

fn scrub_proxy_credentials_bytes(raw: &[u8], proxy_url: &str) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let mut scrubbed = raw.to_vec();
    let cleaned_proxy = proxy_url.trim();
    if !cleaned_proxy.is_empty() {
        let safe_proxy = URL_CREDENTIALS_RE
            .replace_all(cleaned_proxy, "${1}<redacted>@")
            .into_owned();
        scrubbed = replace_bytes(&scrubbed, cleaned_proxy.as_bytes(), safe_proxy.as_bytes());
        for secret in collect_proxy_secret_bytes(cleaned_proxy) {
            scrubbed = replace_bytes(&scrubbed, &secret, b"<redacted>");
        }
    }
    scrubbed
}

fn scrub_proxy_credentials(text: &str, proxy_url: &str) -> String {
    if text.is_empty() {
        return String::new();
    }

    let mut scrubbed = URL_CREDENTIALS_RE
        .replace_all(text, "${1}<redacted>@")
        .into_owned();

    let cleaned_proxy = proxy_url.trim();
    if cleaned_proxy.is_empty() {
        return scrubbed;
    }

    let safe_proxy = URL_CREDENTIALS_RE
        .replace_all(cleaned_proxy, "${1}<redacted>@")
        .into_owned();
    scrubbed = scrubbed.replace(cleaned_proxy, &safe_proxy);

    let mut candidates: BTreeSet<String> = BTreeSet::new();
    let mut add_secret = |val: String| {
        if !val.is_empty() {
            let collapsed = collapse_whitespace(&val);
            candidates.insert(val);
            if !collapsed.is_empty() {
                candidates.insert(collapsed);
            }
        }
    };

    if let Some((_, after_scheme)) = cleaned_proxy.split_once("://") {
        let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            add_secret(userinfo.to_string());
            add_secret(percent_decode_str(userinfo).decode_utf8_lossy().into_owned());
            if let Some((raw_u, raw_p)) = userinfo.split_once(':') {
                add_secret(raw_u.to_string());
                add_secret(percent_decode_str(raw_u).decode_utf8_lossy().into_owned());
                add_secret(raw_p.to_string());
                add_secret(percent_decode_str(raw_p).decode_utf8_lossy().into_owned());
            }
        }
    }

    if let Ok(parsed) = Url::parse(cleaned_proxy) {
        let user = parsed.username();
        add_secret(user.to_string());
        add_secret(percent_decode_str(user).decode_utf8_lossy().into_owned());
        if let Some(pass) = parsed.password() {
            add_secret(pass.to_string());
            add_secret(percent_decode_str(pass).decode_utf8_lossy().into_owned());
        }
    }

    // Replace longest secrets first so shorter substrings do not leave partial remnants.
    let mut ordered: Vec<String> = candidates
        .into_iter()
        .filter(|secret| !secret.is_empty())
        .collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    for secret in ordered {
        scrubbed = scrubbed.replace(&secret, "<redacted>");
    }

    scrubbed
}

fn is_allowed_header(key: &str) -> bool {
    ALLOWED_HEADERS.contains(&key)
        || ALLOWED_HEADER_PREFIXES
            .iter()
            .any(|prefix| key.starts_with(prefix))
}

fn filter_headers_subset(headers: &HeaderMap, proxy_url: &str) -> BTreeMap<String, String> {
    let mut subset: BTreeMap<String, String> = BTreeMap::new();
    for (name, raw_val) in headers.iter() {
        let key = name.as_str().trim().to_ascii_lowercase();
        if !is_allowed_header(&key) {
            continue;
        }
        // Scrub raw header bytes FIRST so percent-encoded non-ASCII or raw byte
        // proxy credentials are redacted before any UTF-8/character conversion.
        let scrubbed_bytes = scrub_proxy_credentials_bytes(raw_val.as_bytes(), proxy_url);
        let raw_str = String::from_utf8_lossy(&scrubbed_bytes);
        // Scrub string credentials BEFORE collapsing whitespace so secrets
        // containing consecutive spaces cannot survive in normalized form.
        let scrubbed_raw = scrub_proxy_credentials(&raw_str, proxy_url);
        let collapsed = collapse_whitespace(&scrubbed_raw);
        if collapsed.is_empty() {
            continue;
        }
        let val = truncate_chars(
            &scrub_proxy_credentials(&collapsed, proxy_url),
            MAX_HEADER_VALUE_CHARS,
        );
        match subset.get_mut(&key) {
            Some(existing) if existing != &val => {
                let merged = format!("{existing}, {val}");
                *existing = truncate_chars(&merged, MAX_HEADER_VALUE_CHARS);
            }
            Some(_) => {}
            None => {
                subset.insert(key, val);
            }
        }
    }
    subset
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeadlineExceeded;

fn decode_body_text_with_deadline(
    raw: &[u8],
    content_type: &str,
    deadline: tokio::time::Instant,
) -> Result<String, DeadlineExceeded> {
    if tokio::time::Instant::now() >= deadline {
        return Err(DeadlineExceeded);
    }
    if raw.is_empty() {
        return Ok(String::new());
    }

    let encoding = if !content_type.is_empty() {
        content_type
            .parse::<mime::Mime>()
            .ok()
            .and_then(|m| {
                m.get_param(mime::CHARSET)
                    .and_then(|c| Encoding::for_label(c.as_str().as_bytes()))
            })
            .unwrap_or(encoding_rs::UTF_8)
    } else {
        encoding_rs::UTF_8
    };

    let mut decoder = encoding.new_decoder();
    let mut out = String::with_capacity(raw.len().min(MAX_RESPONSE_BODY_BYTES));
    let mut offset = 0;

    while offset < raw.len() {
        if tokio::time::Instant::now() >= deadline {
            return Err(DeadlineExceeded);
        }
        let end = (offset + DECODE_CHUNK_BYTES).min(raw.len());
        let last = end == raw.len();
        let chunk = &raw[offset..end];
        let mut chunk_pos = 0;
        loop {
            let needed = decoder
                .max_utf8_buffer_length(chunk.len() - chunk_pos)
                .unwrap_or(4096)
                .max(16);
            out.reserve(needed);
            let (result, read, _) = decoder.decode_to_string(&chunk[chunk_pos..], &mut out, last);
            chunk_pos += read;
            match result {
                encoding_rs::CoderResult::InputEmpty => break,
                encoding_rs::CoderResult::OutputFull => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(DeadlineExceeded);
                    }
                }
            }
        }
        offset = end;
    }

    Ok(out)
}

fn decode_html_entity(entity: &str) -> Option<char> {
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        let code = u32::from_str_radix(hex, 16).ok()?;
        return if code == 0 {
            Some('\u{FFFD}')
        } else {
            char::from_u32(code)
        };
    }
    if let Some(dec) = entity.strip_prefix('#') {
        let code = dec.parse::<u32>().ok()?;
        return if code == 0 {
            Some('\u{FFFD}')
        } else {
            char::from_u32(code)
        };
    }
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "ndash" => Some('\u{2013}'),
        "mdash" => Some('\u{2014}'),
        "lsquo" => Some('\u{2018}'),
        "rsquo" => Some('\u{2019}'),
        "ldquo" => Some('\u{201C}'),
        "rdquo" => Some('\u{201D}'),
        "hellip" => Some('\u{2026}'),
        "bull" => Some('\u{2022}'),
        "middot" => Some('\u{00B7}'),
        "copy" => Some('\u{00A9}'),
        "reg" => Some('\u{00AE}'),
        "trade" => Some('\u{2122}'),
        "euro" => Some('\u{20AC}'),
        "pound" => Some('\u{00A3}'),
        "yen" => Some('\u{00A5}'),
        "laquo" => Some('\u{00AB}'),
        "raquo" => Some('\u{00BB}'),
        "times" => Some('\u{00D7}'),
        "divide" => Some('\u{00F7}'),
        "plusmn" => Some('\u{00B1}'),
        "deg" => Some('\u{00B0}'),
        _ => None,
    }
}

struct NormalizedCollector {
    buf: String,
    char_count: usize,
    max_chars: usize,
    pending_space: bool,
}

impl NormalizedCollector {
    fn new(max_chars: usize) -> Self {
        Self {
            buf: String::new(),
            char_count: 0,
            max_chars: max_chars.max(1),
            pending_space: false,
        }
    }

    fn is_full(&self) -> bool {
        self.char_count >= self.max_chars
    }

    fn push_space(&mut self) {
        if !self.buf.is_empty() {
            self.pending_space = true;
        }
    }

    fn push_char(&mut self, ch: char) {
        let ch = if ch == '\0' { '\u{FFFD}' } else { ch };
        if ch.is_whitespace() {
            self.push_space();
            return;
        }
        if self.char_count >= self.max_chars {
            return;
        }
        if self.pending_space {
            self.buf.push(' ');
            self.char_count += 1;
            self.pending_space = false;
            if self.char_count >= self.max_chars {
                return;
            }
        }
        self.buf.push(ch);
        self.char_count += 1;
    }

    fn push_html_text<F: FnMut() -> bool>(
        &mut self,
        input: &str,
        is_expired: &mut F,
    ) -> Result<(), DeadlineExceeded> {
        let bytes = input.as_bytes();
        let mut i = 0;
        let mut next_check = DEADLINE_CHECK_STRIDE_BYTES;
        while i < bytes.len() && !self.is_full() {
            if i >= next_check {
                if is_expired() {
                    return Err(DeadlineExceeded);
                }
                next_check = i + DEADLINE_CHECK_STRIDE_BYTES;
            }
            if bytes[i] == b'&' {
                let max_end = (i + 16).min(bytes.len());
                if let Some(rel_semi) = bytes[i + 1..max_end].iter().position(|&b| b == b';') {
                    let entity = &input[i + 1..i + 1 + rel_semi];
                    if let Some(ch) = decode_html_entity(entity) {
                        self.push_char(ch);
                        i += rel_semi + 2;
                        continue;
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap();
            self.push_char(ch);
            i += ch.len_utf8();
        }
        Ok(())
    }

    fn finish(self) -> String {
        self.buf
    }
}

fn find_closing_raw_tag_span<F: FnMut() -> bool>(
    bytes: &[u8],
    start: usize,
    tag: &str,
    is_expired: &mut F,
) -> Result<(usize, usize), DeadlineExceeded> {
    let tag_bytes = tag.as_bytes();
    let mut i = start;
    let mut next_check = start + DEADLINE_CHECK_STRIDE_BYTES;
    while i + 2 + tag_bytes.len() <= bytes.len() {
        if i >= next_check {
            if is_expired() {
                return Err(DeadlineExceeded);
            }
            next_check = i + DEADLINE_CHECK_STRIDE_BYTES;
        }
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + tag_bytes.len()].eq_ignore_ascii_case(tag_bytes)
        {
            let after = i + 2 + tag_bytes.len();
            if after == bytes.len()
                || bytes[after] == b'>'
                || bytes[after] == b'/'
                || bytes[after].is_ascii_whitespace()
            {
                let mut end = after;
                let mut end_next_check = after + DEADLINE_CHECK_STRIDE_BYTES;
                while end < bytes.len() && bytes[end] != b'>' {
                    if end >= end_next_check {
                        if is_expired() {
                            return Err(DeadlineExceeded);
                        }
                        end_next_check = end + DEADLINE_CHECK_STRIDE_BYTES;
                    }
                    end += 1;
                }
                let after_close = if end < bytes.len() { end + 1 } else { bytes.len() };
                return Ok((i, after_close));
            }
        }
        i += 1;
    }
    Ok((bytes.len(), bytes.len()))
}

#[derive(Clone, Copy)]
enum TagAttrState {
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    QuotedAttrValue(u8),
    UnquotedAttrValue,
    SelfClosingStart,
}

/// Scans to the closing `>` of a tag using the HTML5 attribute tokenizer state machine,
/// returning `(next_index, self_closing_flag)`.
fn find_tag_end<F: FnMut() -> bool>(
    bytes: &[u8],
    start: usize,
    is_expired: &mut F,
) -> Result<(usize, bool), DeadlineExceeded> {
    let mut i = start;
    let mut next_check = start + DEADLINE_CHECK_STRIDE_BYTES;
    let mut state = TagAttrState::BeforeAttrName;
    while i < bytes.len() {
        if i >= next_check {
            if is_expired() {
                return Err(DeadlineExceeded);
            }
            next_check = i + DEADLINE_CHECK_STRIDE_BYTES;
        }
        let b = bytes[i];
        match state {
            TagAttrState::BeforeAttrName => match b {
                b if b.is_ascii_whitespace() => {}
                b'/' => state = TagAttrState::SelfClosingStart,
                b'>' => return Ok((i + 1, false)),
                _ => state = TagAttrState::AttrName,
            },
            TagAttrState::AttrName => match b {
                b if b.is_ascii_whitespace() => state = TagAttrState::AfterAttrName,
                b'=' => state = TagAttrState::BeforeAttrValue,
                b'/' => state = TagAttrState::SelfClosingStart,
                b'>' => return Ok((i + 1, false)),
                _ => {}
            },
            TagAttrState::AfterAttrName => match b {
                b if b.is_ascii_whitespace() => {}
                b'=' => state = TagAttrState::BeforeAttrValue,
                b'/' => state = TagAttrState::SelfClosingStart,
                b'>' => return Ok((i + 1, false)),
                _ => state = TagAttrState::AttrName,
            },
            TagAttrState::BeforeAttrValue => match b {
                b if b.is_ascii_whitespace() => {}
                b'"' | b'\'' => state = TagAttrState::QuotedAttrValue(b),
                b'>' => return Ok((i + 1, false)),
                _ => state = TagAttrState::UnquotedAttrValue,
            },
            TagAttrState::QuotedAttrValue(q) => {
                if b == q {
                    state = TagAttrState::BeforeAttrName;
                }
            }
            TagAttrState::UnquotedAttrValue => match b {
                b if b.is_ascii_whitespace() => state = TagAttrState::BeforeAttrName,
                b'>' => return Ok((i + 1, false)),
                _ => {}
            },
            TagAttrState::SelfClosingStart => {
                if b == b'>' {
                    return Ok((i + 1, true));
                }
                // Reconsume current byte in BeforeAttrName state.
                state = TagAttrState::BeforeAttrName;
                continue;
            }
        }
        i += 1;
    }
    Ok((bytes.len(), false))
}

fn find_comment_end<F: FnMut() -> bool>(
    bytes: &[u8],
    start: usize,
    is_expired: &mut F,
) -> Result<usize, DeadlineExceeded> {
    let mut i = start;
    let mut next_check = start + DEADLINE_CHECK_STRIDE_BYTES;
    while i + 2 < bytes.len() {
        if i >= next_check {
            if is_expired() {
                return Err(DeadlineExceeded);
            }
            next_check = i + DEADLINE_CHECK_STRIDE_BYTES;
        }
        if bytes[i] == b'-' && bytes[i + 1] == b'-' && bytes[i + 2] == b'>' {
            return Ok(i + 3);
        }
        i += 1;
    }
    Ok(bytes.len())
}

fn find_next_lt<F: FnMut() -> bool>(
    bytes: &[u8],
    start: usize,
    is_expired: &mut F,
) -> Result<usize, DeadlineExceeded> {
    let mut pos = start;
    while pos < bytes.len() {
        let end = (pos + DEADLINE_CHECK_STRIDE_BYTES).min(bytes.len());
        if let Some(rel) = bytes[pos..end].iter().position(|&b| b == b'<') {
            return Ok(pos + rel);
        }
        pos = end;
        if pos < bytes.len() && is_expired() {
            return Err(DeadlineExceeded);
        }
    }
    Ok(bytes.len())
}

fn matches_any_tag(tag_name: &str, tags: &[&str]) -> bool {
    tags.iter().any(|&tag| tag_name.eq_ignore_ascii_case(tag))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SvgIntegrationTag {
    ForeignObject,
    Desc,
    Title,
}

impl SvgIntegrationTag {
    fn from_tag_name(tag_name: &str) -> Option<Self> {
        if tag_name.eq_ignore_ascii_case("foreignobject") {
            Some(Self::ForeignObject)
        } else if tag_name.eq_ignore_ascii_case("desc") {
            Some(Self::Desc)
        } else if tag_name.eq_ignore_ascii_case("title") {
            Some(Self::Title)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IgnoredContext {
    Svg,
    SvgIntegration(SvgIntegrationTag),
    Template,
}

/// Streaming, O(1)-call-stack, deadline-checked HTML `<title>` and visible text extractor.
/// Runs synchronously on the attempt's own task so parsing can NEVER outlive the
/// scrape deadline or overlap with the next request after returning.
fn extract_html_metadata_with_clock<F: FnMut() -> bool>(
    html_text: &str,
    max_text_chars: usize,
    is_expired: &mut F,
) -> Result<(String, String), DeadlineExceeded> {
    if is_expired() {
        return Err(DeadlineExceeded);
    }
    if html_text.is_empty() {
        return Ok((String::new(), String::new()));
    }

    let bytes = html_text.as_bytes();
    let len = bytes.len();

    let mut title = NormalizedCollector::new(MAX_TITLE_CHARS);
    let mut text = NormalizedCollector::new(max_text_chars);
    let mut saw_title = false;
    let mut ignored_stack: Vec<IgnoredContext> = Vec::new();

    let mut i: usize = 0;
    let mut next_deadline_check: usize = DEADLINE_CHECK_STRIDE_BYTES;

    while i < len {
        if i >= next_deadline_check {
            if is_expired() {
                return Err(DeadlineExceeded);
            }
            next_deadline_check = i + DEADLINE_CHECK_STRIDE_BYTES;
        }
        if saw_title && text.is_full() {
            break;
        }

        let in_ignored = !ignored_stack.is_empty();
        let in_foreign_svg = matches!(ignored_stack.last(), Some(IgnoredContext::Svg));

        if bytes[i] == b'<' {
            // HTML comment: <!-- ... -->
            if bytes[i..].starts_with(b"<!--") {
                i = find_comment_end(bytes, i + 4, is_expired)?;
                continue;
            }
            // Declaration or processing instruction: <!...> or <?...>
            if i + 1 < len && (bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
                let (next_i, _) = find_tag_end(bytes, i + 2, is_expired)?;
                i = next_i;
                continue;
            }

            let is_end = i + 1 < len && bytes[i + 1] == b'/';
            let name_start = if is_end { i + 2 } else { i + 1 };
            let mut name_end = name_start;
            // Per HTML5 tag-open / tag-name states, a tag name starts with an ASCII
            // letter and continues until ASCII whitespace, '/', or '>' (so custom
            // elements like <style_theme-banner> or <svg_icon-panel> are never
            // truncated to <style> or <svg>).
            if name_start < len && bytes[name_start].is_ascii_alphabetic() {
                name_end += 1;
                let mut name_next_check = name_start + DEADLINE_CHECK_STRIDE_BYTES;
                while name_end < len
                    && !bytes[name_end].is_ascii_whitespace()
                    && bytes[name_end] != b'/'
                    && bytes[name_end] != b'>'
                {
                    if name_end >= name_next_check {
                        if is_expired() {
                            return Err(DeadlineExceeded);
                        }
                        name_next_check = name_end + DEADLINE_CHECK_STRIDE_BYTES;
                    }
                    name_end += 1;
                }
            }

            // Stray '<' not starting a tag name -> treat as text.
            if name_end == name_start {
                if !in_ignored {
                    text.push_char('<');
                }
                i += 1;
                continue;
            }

            let tag_name = &html_text[name_start..name_end];
            let (tag_end, tag_self_closing) = find_tag_end(bytes, name_end, is_expired)?;

            // Inside foreign <svg> content, child tags (<title/>, <style/>, <script/>,
            // etc.) are SVG elements rather than HTML RAWTEXT/RCDATA elements; SVG HTML
            // integration points (<foreignObject>, <desc>, <title>) switch back to HTML
            // parsing while staying inside the ignored SVG subtree.
            if in_foreign_svg {
                if tag_name.eq_ignore_ascii_case("svg") {
                    if is_end {
                        ignored_stack.pop();
                    } else if !tag_self_closing {
                        ignored_stack.push(IgnoredContext::Svg);
                    }
                } else if !is_end && !tag_self_closing {
                    if let Some(integration) = SvgIntegrationTag::from_tag_name(tag_name) {
                        ignored_stack.push(IgnoredContext::SvgIntegration(integration));
                    }
                }
                i = tag_end;
                continue;
            }

            if !is_end {
                if tag_name.eq_ignore_ascii_case("svg") {
                    if !tag_self_closing {
                        ignored_stack.push(IgnoredContext::Svg);
                    }
                } else if tag_name.eq_ignore_ascii_case("template") {
                    ignored_stack.push(IgnoredContext::Template);
                } else if matches_any_tag(tag_name, IGNORED_RAW_HTML_TAGS) {
                    let (_, after_close) =
                        find_closing_raw_tag_span(bytes, tag_end, tag_name, is_expired)?;
                    i = after_close;
                    continue;
                } else if tag_name.eq_ignore_ascii_case("title") {
                    // Per HTML5 RCDATA rules, HTML <title> contents are literal text +
                    // character references until </title> (output suppressed in ignored scopes).
                    let (content_end, after_close) =
                        find_closing_raw_tag_span(bytes, tag_end, "title", is_expired)?;
                    if !in_ignored {
                        title.push_html_text(&html_text[tag_end..content_end], is_expired)?;
                        saw_title = true;
                    }
                    i = after_close;
                    continue;
                } else if tag_name.eq_ignore_ascii_case("textarea") {
                    // Per HTML5 RCDATA rules, HTML <textarea> contents are literal text +
                    // character references until </textarea>.
                    let (content_end, after_close) =
                        find_closing_raw_tag_span(bytes, tag_end, "textarea", is_expired)?;
                    if !in_ignored {
                        text.push_space();
                        text.push_html_text(&html_text[tag_end..content_end], is_expired)?;
                        text.push_space();
                    }
                    i = after_close;
                    continue;
                } else if !in_ignored {
                    text.push_space();
                }
            } else if tag_name.eq_ignore_ascii_case("template") {
                if matches!(ignored_stack.last(), Some(IgnoredContext::Template)) {
                    ignored_stack.pop();
                }
            } else if let Some(integration) = SvgIntegrationTag::from_tag_name(tag_name) {
                if matches!(
                    ignored_stack.last(),
                    Some(IgnoredContext::SvgIntegration(top)) if *top == integration
                ) {
                    ignored_stack.pop();
                }
            } else if tag_name.eq_ignore_ascii_case("svg") {
                // Closing </svg> inside an unclosed SVG HTML integration point pops back
                // through the enclosing <svg> (without crossing a <template> boundary).
                if matches!(
                    ignored_stack.last(),
                    Some(IgnoredContext::SvgIntegration(_))
                ) {
                    while matches!(
                        ignored_stack.last(),
                        Some(IgnoredContext::SvgIntegration(_))
                    ) {
                        ignored_stack.pop();
                    }
                    if matches!(ignored_stack.last(), Some(IgnoredContext::Svg)) {
                        ignored_stack.pop();
                    }
                }
            } else if !in_ignored {
                text.push_space();
            }

            i = tag_end;
            continue;
        }

        let next_lt = find_next_lt(bytes, i, is_expired)?;
        if !in_ignored {
            let chunk = &html_text[i..next_lt];
            text.push_html_text(chunk, is_expired)?;
        }
        i = next_lt;
    }

    if is_expired() {
        return Err(DeadlineExceeded);
    }

    Ok((title.finish(), text.finish()))
}

fn extract_html_metadata_with_deadline(
    html_text: &str,
    max_text_chars: usize,
    deadline: tokio::time::Instant,
) -> Result<(String, String), DeadlineExceeded> {
    let mut is_expired = || tokio::time::Instant::now() >= deadline;
    extract_html_metadata_with_clock(html_text, max_text_chars, &mut is_expired)
}

#[cfg(test)]
fn extract_html_metadata(html_text: &str, max_text_chars: usize) -> (String, String) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    extract_html_metadata_with_deadline(html_text, max_text_chars, deadline)
        .expect("extract_html_metadata test helper should not time out")
}

fn read_cgroup_bytes(path: &Path) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let val = trimmed.parse::<u64>().ok()?;
    (val > 0).then_some(val)
}

fn read_process_memory_bytes() -> u64 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb_token) = rest.split_whitespace().next() {
                    if let Ok(kb) = kb_token.parse::<u64>() {
                        if kb > 0 {
                            return kb.saturating_mul(1024);
                        }
                    }
                }
            }
        }
    }
    1024 * 1024
}

struct MemorySampler {
    scope: String,
    pinned_path: Option<PathBuf>,
    peak_bytes: Arc<AtomicU64>,
    stop_flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl MemorySampler {
    fn start(cgroup_paths: &[PathBuf], interval: Duration) -> Self {
        let mut scope = PROCESS_FALLBACK_SCOPE.to_string();
        let mut pinned_path: Option<PathBuf> = None;
        let mut initial_bytes: u64 = 0;

        for path in cgroup_paths {
            if let Some(reading) = read_cgroup_bytes(path) {
                scope = DEFAULT_MEMORY_SCOPE.to_string();
                pinned_path = Some(path.clone());
                initial_bytes = reading;
                break;
            }
        }

        if pinned_path.is_none() {
            initial_bytes = read_process_memory_bytes();
        }

        let peak_bytes = Arc::new(AtomicU64::new(initial_bytes));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());

        let task_peak = Arc::clone(&peak_bytes);
        let task_stop = Arc::clone(&stop_flag);
        let task_notify = Arc::clone(&notify);
        let task_path = pinned_path.clone();
        let tick = interval.max(Duration::from_millis(5));

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = task_notify.notified() => break,
                    _ = tokio::time::sleep(tick) => {
                        if task_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let sample = match &task_path {
                            Some(path) => read_cgroup_bytes(path),
                            None => Some(read_process_memory_bytes()),
                        };
                        if let Some(bytes) = sample {
                            task_peak.fetch_max(bytes, Ordering::Relaxed);
                        }
                    }
                }
            }
        });

        Self {
            scope,
            pinned_path,
            peak_bytes,
            stop_flag,
            notify,
            handle: Some(handle),
        }
    }

    async fn stop(mut self) -> (f64, String) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.notify.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = handle.await;
        }
        let final_sample = match &self.pinned_path {
            Some(path) => read_cgroup_bytes(path),
            None => Some(read_process_memory_bytes()),
        };
        if let Some(bytes) = final_sample {
            self.peak_bytes.fetch_max(bytes, Ordering::Relaxed);
        }
        let peak_bytes = self.peak_bytes.load(Ordering::Relaxed);
        let peak_mb = ((peak_bytes as f64 / (1024.0 * 1024.0)) * 100.0).round() / 100.0;
        (peak_mb, self.scope.clone())
    }
}

impl Drop for MemorySampler {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.notify.notify_one();
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn format_error_chain(err: &dyn StdError) -> String {
    let mut parts = vec![err.to_string()];
    let mut source = err.source();
    while let Some(cause) = source {
        let msg = cause.to_string();
        if !parts.iter().any(|existing| existing == &msg) {
            parts.push(msg);
        }
        source = cause.source();
    }
    parts.join(": ")
}

fn classify_wreq_error(err: &wreq::Error, msg_lower: &str) -> &'static str {
    if err.is_timeout() || msg_lower.contains("timed out") || msg_lower.contains("timeout") {
        return "timeout";
    }
    if err.is_proxy_connect()
        || err.is_proxy_auth()
        || msg_lower.contains("proxy")
        || msg_lower.contains("407")
        || msg_lower.contains("tunnel")
    {
        return "proxy_error";
    }
    if err.is_connect()
        || err.is_dns()
        || err.is_tls()
        || err.is_connection_reset()
        || msg_lower.contains("dns")
        || msg_lower.contains("tls")
        || msg_lower.contains("ssl")
        || msg_lower.contains("certificate")
        || msg_lower.contains("connection")
        || msg_lower.contains("socket")
        || msg_lower.contains("network")
    {
        return "network_error";
    }
    "scrape_error"
}

async fn execute_scrape(target_url: &str, proxy_url: &str, timeout: Duration) -> ScrapeOutcome {
    let deadline = tokio::time::Instant::now() + timeout;

    let validated_proxy = match validate_proxy_url(proxy_url) {
        Ok(p) => p,
        Err(err) => {
            return ScrapeOutcome {
                http_status: 0,
                final_url: scrub_proxy_credentials(target_url, proxy_url),
                title: String::new(),
                content_type: String::new(),
                body_bytes: 0,
                visible_text_sample: String::new(),
                headers_subset: BTreeMap::new(),
                error_kind: "proxy_error".to_string(),
                error_message: scrub_proxy_credentials(&err, proxy_url),
            };
        }
    };

    let attempt_fut = async {
        let mut builder = Client::builder()
            .emulation(Emulation::Chrome149)
            .no_proxy()
            .cookie_store(true)
            .gzip(true)
            .brotli(true)
            .zstd(true)
            .deflate(true)
            .redirect(redirect::Policy::limited(MAX_REDIRECT_HOPS))
            .connect_timeout(timeout)
            .timeout(timeout);

        if let Some(ref p_url) = validated_proxy {
            match Proxy::all(p_url) {
                Ok(proxy) => {
                    builder = builder.proxy(proxy);
                }
                Err(err) => {
                    let raw_msg = format_error_chain(&err);
                    return ScrapeOutcome {
                        http_status: 0,
                        final_url: scrub_proxy_credentials(target_url, proxy_url),
                        title: String::new(),
                        content_type: String::new(),
                        body_bytes: 0,
                        visible_text_sample: String::new(),
                        headers_subset: BTreeMap::new(),
                        error_kind: "proxy_error".to_string(),
                        error_message: scrub_proxy_credentials(
                            &format!("proxy configuration failed: {raw_msg}"),
                            proxy_url,
                        ),
                    };
                }
            }
        }

        let client = match builder.build() {
            Ok(c) => c,
            Err(err) => {
                let raw_msg = format_error_chain(&err);
                let kind = if validated_proxy.is_some()
                    && raw_msg.to_ascii_lowercase().contains("proxy")
                {
                    "proxy_error"
                } else {
                    "scrape_error"
                };
                return ScrapeOutcome {
                    http_status: 0,
                    final_url: scrub_proxy_credentials(target_url, proxy_url),
                    title: String::new(),
                    content_type: String::new(),
                    body_bytes: 0,
                    visible_text_sample: String::new(),
                    headers_subset: BTreeMap::new(),
                    error_kind: kind.to_string(),
                    error_message: scrub_proxy_credentials(
                        &format!("wreq client build failed: {raw_msg}"),
                        proxy_url,
                    ),
                };
            }
        };

        let resp = match client.get(target_url).send().await {
            Ok(r) => r,
            Err(err) => {
                let raw_msg = format_error_chain(&err);
                let msg_lower = raw_msg.to_ascii_lowercase();
                let err_kind = classify_wreq_error(&err, &msg_lower);
                return ScrapeOutcome {
                    http_status: 0,
                    final_url: scrub_proxy_credentials(target_url, proxy_url),
                    title: String::new(),
                    content_type: String::new(),
                    body_bytes: 0,
                    visible_text_sample: String::new(),
                    headers_subset: BTreeMap::new(),
                    error_kind: err_kind.to_string(),
                    error_message: scrub_proxy_credentials(&raw_msg, proxy_url),
                };
            }
        };

        let status = resp.status().as_u16();
        // Forwarding HTTP proxies return 407 as a normal HTTP response rather than a
        // transport error; surface it as proxy_error so the runner classifies it accurately.
        if validated_proxy.is_some() && status == 407 {
            return ScrapeOutcome {
                http_status: 0,
                final_url: scrub_proxy_credentials(target_url, proxy_url),
                title: String::new(),
                content_type: String::new(),
                body_bytes: 0,
                visible_text_sample: String::new(),
                headers_subset: BTreeMap::new(),
                error_kind: "proxy_error".to_string(),
                error_message: "proxy authentication required (HTTP 407)".to_string(),
            };
        }

        let final_url = resp.uri().to_string();
        let mut headers_subset = filter_headers_subset(resp.headers(), proxy_url);
        let content_type = headers_subset
            .get("content-type")
            .cloned()
            .unwrap_or_default();
        if !content_type.is_empty() && !headers_subset.contains_key("content-type") {
            headers_subset.insert(
                "content-type".to_string(),
                truncate_chars(&content_type, MAX_HEADER_VALUE_CHARS),
            );
        }

        let mut body: Vec<u8> = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(err) => {
                    let raw_msg = format_error_chain(&err);
                    let msg_lower = raw_msg.to_ascii_lowercase();
                    let err_kind = classify_wreq_error(&err, &msg_lower);
                    return ScrapeOutcome {
                        http_status: 0,
                        final_url: scrub_proxy_credentials(target_url, proxy_url),
                        title: String::new(),
                        content_type: String::new(),
                        body_bytes: 0,
                        visible_text_sample: String::new(),
                        headers_subset: BTreeMap::new(),
                        error_kind: err_kind.to_string(),
                        error_message: scrub_proxy_credentials(&raw_msg, proxy_url),
                    };
                }
            };
            let remaining = MAX_RESPONSE_BODY_BYTES.saturating_sub(body.len());
            if remaining == 0 {
                break;
            }
            let take = chunk.len().min(remaining);
            body.extend_from_slice(&chunk[..take]);
            if body.len() >= MAX_RESPONSE_BODY_BYTES {
                break;
            }
        }

        let body_bytes = body.len();
        let html_text = match decode_body_text_with_deadline(&body, &content_type, deadline) {
            Ok(text) => text,
            Err(DeadlineExceeded) => {
                return ScrapeOutcome {
                    http_status: 0,
                    final_url: scrub_proxy_credentials(target_url, proxy_url),
                    title: String::new(),
                    content_type: String::new(),
                    body_bytes: 0,
                    visible_text_sample: String::new(),
                    headers_subset: BTreeMap::new(),
                    error_kind: "timeout".to_string(),
                    error_message: format!("wreq request timed out after {}ms", timeout.as_millis()),
                };
            }
        };
        let (title, visible_text_sample) =
            match extract_html_metadata_with_deadline(&html_text, DEFAULT_VISIBLE_TEXT_CHARS, deadline)
            {
                Ok(meta) => meta,
                Err(DeadlineExceeded) => {
                    return ScrapeOutcome {
                        http_status: 0,
                        final_url: scrub_proxy_credentials(target_url, proxy_url),
                        title: String::new(),
                        content_type: String::new(),
                        body_bytes: 0,
                        visible_text_sample: String::new(),
                        headers_subset: BTreeMap::new(),
                        error_kind: "timeout".to_string(),
                        error_message: format!(
                            "wreq request timed out after {}ms",
                            timeout.as_millis()
                        ),
                    };
                }
            };

        ScrapeOutcome {
            http_status: status,
            final_url: scrub_proxy_credentials(
                if final_url.is_empty() {
                    target_url
                } else {
                    &final_url
                },
                proxy_url,
            ),
            title,
            content_type,
            body_bytes,
            visible_text_sample,
            headers_subset,
            error_kind: String::new(),
            error_message: String::new(),
        }
    };

    match tokio::time::timeout_at(deadline, attempt_fut).await {
        Ok(outcome) => outcome,
        Err(_) => ScrapeOutcome {
            http_status: 0,
            final_url: scrub_proxy_credentials(target_url, proxy_url),
            title: String::new(),
            content_type: String::new(),
            body_bytes: 0,
            visible_text_sample: String::new(),
            headers_subset: BTreeMap::new(),
            error_kind: "timeout".to_string(),
            error_message: format!("wreq request timed out after {}ms", timeout.as_millis()),
        },
    }
}

async fn healthz_handler() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        adapter: ADAPTER_SLUG,
        supports_screenshots: false,
        tool_version: WREQ_TOOL_VERSION,
    })
}

async fn scrape_handler(State(state): State<AppState>, raw_body: bytes::Bytes) -> Response {
    let req: ScrapeRequest = match serde_json::from_slice(&raw_body) {
        Ok(parsed) => parsed,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "invalid json request body".to_string(),
                }),
            )
                .into_response();
        }
    };

    let target_url = match validate_target_url(&req.url) {
        Ok(u) => u,
        Err(msg) => {
            return (StatusCode::BAD_REQUEST, Json(ErrorBody { error: msg })).into_response();
        }
    };

    let timeout_ms = match req.timeout_ms {
        Some(v) if v > 0 => (v as u64).min(600_000),
        _ => DEFAULT_TIMEOUT_MS,
    };
    let timeout = Duration::from_millis(timeout_ms);
    let proxy_url = req.proxy_url.trim().to_string();

    // Enforce strict concurrency = 1 active attempt per container.
    let _guard = state.scrape_lock.lock().await;
    let started = Instant::now();
    let sampler = MemorySampler::start(&state.cgroup_paths, state.sample_interval);

    let outcome = execute_scrape(&target_url, &proxy_url, timeout).await;

    let (peak_memory_mb, memory_scope) = sampler.stop().await;
    let timing_ms = (started.elapsed().as_millis() as u64).max(1);

    let payload = ScrapeResponse {
        http_status: outcome.http_status,
        final_url: outcome.final_url,
        title: outcome.title,
        content_type: outcome.content_type,
        body_bytes: outcome.body_bytes,
        visible_text_sample: outcome.visible_text_sample,
        headers_subset: outcome.headers_subset,
        timing_ms,
        peak_memory_mb,
        memory_scope,
        error_kind: outcome.error_kind,
        error_message: outcome.error_message,
    };

    (StatusCode::OK, Json(payload)).into_response()
}

async fn not_found_handler() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorBody {
            error: "not found".to_string(),
        }),
    )
        .into_response()
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/scrape", post(scrape_handler))
        .fallback(not_found_handler)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .with_state(state)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    let bind_env = env::var("ADAPTER_BIND_ADDR").ok();
    let bind_addr = parse_bind_addr(bind_env.as_deref()).expect("invalid ADAPTER_BIND_ADDR");
    let cgroup_paths: Vec<PathBuf> = DEFAULT_CGROUP_PATHS.iter().map(PathBuf::from).collect();
    let state = AppState::new(cgroup_paths, DEFAULT_SAMPLE_INTERVAL);

    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind adapter listener");

    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("adapter server exited with error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};
    use std::sync::atomic::AtomicUsize;

    async fn spawn_test_adapter(cgroup_paths: Vec<PathBuf>) -> SocketAddr {
        let state = AppState::new(cgroup_paths, Duration::from_millis(10));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });
        addr
    }

    async fn spawn_target_server() -> (SocketAddr, Arc<AtomicUsize>) {
        let active = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));

        let active_slow = Arc::clone(&active);
        let max_slow = Arc::clone(&max_concurrent);

        let app = Router::new()
            .route(
                "/ok",
                get(|| async {
                    let mut headers = axum::http::HeaderMap::new();
                    headers.insert(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    );
                    headers.insert(
                        HeaderName::from_static("server"),
                        HeaderValue::from_static("cloudflare"),
                    );
                    headers.insert(
                        HeaderName::from_static("cf-ray"),
                        HeaderValue::from_static("9abc1234-LHR"),
                    );
                    headers.insert(
                        HeaderName::from_static("x-kpsdk-ct"),
                        HeaderValue::from_static("token-123"),
                    );
                    headers.insert(
                        HeaderName::from_static("x-kpsdk-cd"),
                        HeaderValue::from_static("custom-prefix"),
                    );
                    headers.insert(
                        HeaderName::from_static("set-cookie"),
                        HeaderValue::from_static("secret=should-be-dropped"),
                    );
                    (
                        StatusCode::OK,
                        headers,
                        "<!doctype html><html><head><title>  Rust &amp; wreq  </title><style>.x{color:red}</style></head><body><script>window.secret=1;</script><h1>Hello   World</h1><p>Native &quot;Rust&quot; HTTP!</p><noscript>ignored</noscript><svg><text>svg-ignored</text></svg></body></html>",
                    )
                }),
            )
            .route(
                "/redirect",
                get(|| async {
                    let mut headers = axum::http::HeaderMap::new();
                    headers.insert(
                        HeaderName::from_static("location"),
                        HeaderValue::from_static("/ok"),
                    );
                    (StatusCode::FOUND, headers, "")
                }),
            )
            .route(
                "/slow",
                get(move || {
                    let active_c = Arc::clone(&active_slow);
                    let max_c = Arc::clone(&max_slow);
                    async move {
                        let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                        max_c.fetch_max(cur, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        active_c.fetch_sub(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            [(
                                HeaderName::from_static("content-type"),
                                HeaderValue::from_static("text/html; charset=utf-8"),
                            )],
                            "<html><head><title>Slow</title></head><body>done</body></html>",
                        )
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (addr, max_concurrent)
    }

    #[test]
    fn test_parse_bind_addr() {
        assert_eq!(
            parse_bind_addr(Some(":8090")).unwrap(),
            "0.0.0.0:8090".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_bind_addr(None).unwrap(),
            "127.0.0.1:8090".parse::<SocketAddr>().unwrap()
        );
        assert!(parse_bind_addr(Some("not-an-addr")).is_err());
    }

    #[test]
    fn test_scrub_proxy_credentials_redacts_raw_and_decoded() {
        let proxy = "http://user_abc:p%40ss%3Asecret123@proxy.internal:8080";
        let raw = "connect error via http://user_abc:p%40ss%3Asecret123@proxy.internal:8080 (auth p@ss:secret123 for user_abc)";
        let scrubbed = scrub_proxy_credentials(raw, proxy);
        assert!(!scrubbed.contains("user_abc"), "leaked username: {scrubbed}");
        assert!(
            !scrubbed.contains("secret123"),
            "leaked password: {scrubbed}"
        );
        assert!(!scrubbed.contains("p%40ss"), "leaked encoded pass: {scrubbed}");
        assert!(
            scrubbed.contains("http://<redacted>@proxy.internal:8080"),
            "expected redacted proxy URL: {scrubbed}"
        );
    }

    #[test]
    fn test_extract_html_metadata_ignores_script_style_noscript_svg() {
        let html = "<html><head><title>  Hello &amp;  World </title><style>body{display:none}</style></head><body><script>var a = 'bad';</script><p>First   paragraph</p><template>tpl</template><noscript>nojs</noscript><svg><text>vector</text></svg><div>Second &lt;item&gt;</div></body></html>";
        let (title, text) = extract_html_metadata(html, 4000);
        assert_eq!(title, "Hello & World");
        assert_eq!(text, "First paragraph Second <item>");
    }

    #[test]
    fn test_filter_headers_subset_allowlist_and_scrub() {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "text/html; charset=utf-8".parse().unwrap());
        headers.insert("cf-ray", "12345-LHR".parse().unwrap());
        headers.insert("x-kpsdk-ct", "tok1".parse().unwrap());
        headers.insert("x-kpsdk-extra", "tok2".parse().unwrap());
        headers.insert("set-cookie", "session=secret".parse().unwrap());
        headers.insert(
            "location",
            "https://example.com/?via=http://alice:hunter2@proxy.local:8080"
                .parse()
                .unwrap(),
        );
        headers.insert(
            "server",
            "edge my  secret   pass node".parse().unwrap(),
        );
        // Raw non-ASCII UTF-8 bytes matching percent-encoded proxy password "pässwörd"
        headers.insert(
            "x-iinfo",
            wreq::header::HeaderValue::from_bytes(b"node p\xc3\xa4ssw\xc3\xb6rd edge").unwrap(),
        );

        let subset = filter_headers_subset(
            &headers,
            "http://alice:my%20%20secret%20%20%20pass@proxy.local:8080",
        );
        assert_eq!(
            subset.get("content-type").map(String::as_str),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(subset.get("cf-ray").map(String::as_str), Some("12345-LHR"));
        assert_eq!(subset.get("x-kpsdk-ct").map(String::as_str), Some("tok1"));
        assert_eq!(
            subset.get("x-kpsdk-extra").map(String::as_str),
            Some("tok2")
        );
        assert!(!subset.contains_key("set-cookie"));
        let loc = subset.get("location").unwrap();
        assert!(!loc.contains("alice") && !loc.contains("hunter2"));
        let server = subset.get("server").unwrap();
        assert!(
            !server.contains("secret") && !server.contains("pass"),
            "multi-space secret survived header normalization: {server}"
        );

        // Verify percent-encoded non-ASCII UTF-8 password is redacted from raw header bytes.
        let subset_non_ascii = filter_headers_subset(
            &headers,
            "http://alice:p%C3%A4ssw%C3%B6rd@proxy.local:8080",
        );
        let xiinfo = subset_non_ascii.get("x-iinfo").unwrap();
        assert!(
            !xiinfo.contains("pässwörd") && !xiinfo.contains("ssw") && xiinfo.contains("<redacted>"),
            "non-ASCII password leaked in header: {xiinfo}"
        );
    }

    #[tokio::test]
    async fn test_metadata_extraction_aborts_immediately_on_expired_deadline() {
        let huge_html = format!(
            "<html><body>{}<p>tail</p></body></html>",
            "<div>".repeat(50_000)
        );
        let started = Instant::now();
        let expired = tokio::time::Instant::now() - Duration::from_millis(1);
        let res = extract_html_metadata_with_deadline(&huge_html, 4000, expired);
        assert_eq!(res, Err(DeadlineExceeded));
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "expired metadata parse should abort immediately"
        );

        // Also test deadline expiring mid-scan inside a large body on decode + parse.
        let started_decode = Instant::now();
        let decode_res = decode_body_text_with_deadline(
            huge_html.as_bytes(),
            "text/html; charset=utf-8",
            expired,
        );
        assert_eq!(decode_res, Err(DeadlineExceeded));
        assert!(started_decode.elapsed() < Duration::from_millis(50));
    }

    #[test]
    fn test_whitespace_does_not_crowd_out_visible_text_sample() {
        let html = format!(
            "<!doctype html>{}<html><head><title>  Real   Title  </title></head><body>{}<p>Actual content</p></body></html>",
            " ".repeat(20_000),
            "\n\t  ".repeat(5_000)
        );
        let (title, text) = extract_html_metadata(&html, 4000);
        assert_eq!(title, "Real Title");
        assert_eq!(text, "Actual content");
    }

    #[test]
    fn test_nul_characters_and_zero_entities_replaced_with_replacement_char() {
        let html = "<html><head><title>Bad\0Title&#0;Hex&#x0;</title></head><body>Body\0&#0;&#x00;Text</body></html>";
        let (title, text) = extract_html_metadata(html, 4000);
        assert!(!title.contains('\0'), "title must not contain NUL: {title:?}");
        assert!(!text.contains('\0'), "text must not contain NUL: {text:?}");
        assert_eq!(title, "Bad\u{FFFD}Title\u{FFFD}Hex\u{FFFD}");
        assert_eq!(text, "Body\u{FFFD}\u{FFFD}\u{FFFD}Text");
    }

    #[test]
    fn test_title_rcdata_preserves_literal_script_tag_and_body_text() {
        let html = "<!doctype html><html><head><title>Using <script> safely &amp; <!-- literal --></title></head><body><h1>Main Article</h1><p>Visible content preserved.</p></body></html>";
        let (title, text) = extract_html_metadata(html, 4000);
        assert_eq!(title, "Using <script> safely & <!-- literal -->");
        assert_eq!(text, "Main Article Visible content preserved.");
    }

    #[test]
    fn test_textarea_rcdata_preserves_following_article_and_page_title() {
        let html = "<!doctype html><html><head><title>Real Page</title></head><body><textarea><title>Draft &amp; <script></textarea><article>Visible content</article></body></html>";
        let (title, text) = extract_html_metadata(html, 4000);
        assert_eq!(title, "Real Page");
        assert_eq!(text, "<title>Draft & <script> Visible content");

        // Unquoted attribute ending in '/' must NOT treat <textarea> as self-closing.
        let html_slash = "<!doctype html><html><head><title>Real Page</title></head><body><textarea data-path=/draft/><title>Draft</textarea><article>Visible content</article></body></html>";
        let (title_slash, text_slash) = extract_html_metadata(html_slash, 4000);
        assert_eq!(title_slash, "Real Page");
        assert_eq!(text_slash, "<title>Draft Visible content");

        // Literal <textarea> inside <template><title>...</title></template> must not swallow body.
        let html_tpl = "<!doctype html><html><head><title>Top Title</title></head><body><template><title><textarea></title></template><main>Preserved body</main></body></html>";
        let (title_tpl, text_tpl) = extract_html_metadata(html_tpl, 4000);
        assert_eq!(title_tpl, "Top Title");
        assert_eq!(text_tpl, "Preserved body");

        // Self-closing <svg> with a valueless attribute closes immediately and preserves body,
        // while an unquoted attribute ending in '/' does NOT self-close <svg>.
        let html_svg_valueless =
            "<!doctype html><html><body><svg data-icon/><main>Preserved body</main></body></html>";
        let (_, text_svg_valueless) = extract_html_metadata(html_svg_valueless, 4000);
        assert_eq!(text_svg_valueless, "Preserved body");

        let html_svg_unquoted =
            "<!doctype html><html><body><svg data-path=/icon/>ignored-svg</svg><main>After svg</main></body></html>";
        let (_, text_svg_unquoted) = extract_html_metadata(html_svg_unquoted, 4000);
        assert_eq!(text_svg_unquoted, "After svg");

        // Self-closing SVG child elements (<title/>, <style/>, <script/>) must not
        // trigger HTML RCDATA/RAWTEXT scanning or suppress following content.
        let html_svg_children =
            "<!doctype html><html><body><svg><title /><style /><script /></svg><main>Article</main></body></html>";
        let (_, text_svg_children) = extract_html_metadata(html_svg_children, 4000);
        assert_eq!(text_svg_children, "Article");

        // SVG <foreignObject> is an HTML integration point: <style> inside it uses HTML
        // RAWTEXT rules so literal "<svg>" inside CSS never corrupts SVG nesting depth.
        let html_svg_foreign_object =
            "<!doctype html><html><body><svg><foreignObject><style>.icon::before{content:\"<svg>\"}</style></foreignObject></svg><main>Article</main></body></html>";
        let (_, text_svg_fo) = extract_html_metadata(html_svg_foreign_object, 4000);
        assert_eq!(text_svg_fo, "Article");

        // Custom elements sharing a raw/foreign tag prefix must not trigger <style>/<svg> skipping.
        let html_custom =
            "<!doctype html><html><body><style_theme-banner>Banner</style_theme-banner><svg_icon-panel>Icon</svg_icon-panel><main>Article</main></body></html>";
        let (_, text_custom) = extract_html_metadata(html_custom, 4000);
        assert_eq!(text_custom, "Banner Icon Article");
    }

    #[test]
    fn test_mid_scan_deadline_expiry_aborts_every_inner_loop() {
        // Each input is a single construct starting at byte 0 with no trailing nodes,
        // so without an inner-loop check the outer loop + entry + final check can make
        // at most 2 clock calls total. Requiring >= 4 calls to expire therefore proves
        // the targeted inner loop itself triggered expiry mid-scan.
        let cases: Vec<(&str, String)> = vec![
            ("plain-text-run", "a".repeat(32_768)),
            ("long-tag-name", format!("<{}>", "a".repeat(32_768))),
            (
                "long-attribute",
                format!("<div data=\"{}\">", "x".repeat(32_768)),
            ),
            (
                "long-raw-element-content",
                format!("<script>{}</script>", "x".repeat(32_768)),
            ),
            (
                "long-raw-closing-tag",
                format!("<script>x</script{}>", " ".repeat(32_768)),
            ),
            ("long-comment", format!("<!--{}-->", "x".repeat(32_768))),
        ];

        for (label, html) in cases {
            let mut checks = 0usize;
            let mut is_expired = || {
                checks += 1;
                checks >= 4
            };
            let res = extract_html_metadata_with_clock(&html, 4000, &mut is_expired);
            assert_eq!(
                res,
                Err(DeadlineExceeded),
                "case {label} did not abort mid-scan (checks={checks})"
            );
            assert_eq!(
                checks, 4,
                "case {label} should stop immediately on the 4th check"
            );
        }

        // Isolate NormalizedCollector::push_html_text directly with 32 KiB of whitespace
        // (which never fills char_count) so only its internal stride check can expire.
        let ws = " ".repeat(32_768);
        let mut collector = NormalizedCollector::new(4000);
        let mut ws_checks = 0usize;
        let mut ws_expired = || {
            ws_checks += 1;
            ws_checks >= 4
        };
        assert_eq!(
            collector.push_html_text(&ws, &mut ws_expired),
            Err(DeadlineExceeded)
        );
        assert_eq!(ws_checks, 4);
    }

    #[test]
    fn test_extract_html_metadata_deeply_nested_html_does_not_overflow_stack() {
        let depth = 15_000;
        let mut html = String::with_capacity(depth * 11 + 64);
        html.push_str("<html><head><title>Deep</title></head><body>");
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str("leaf-text");
        for _ in 0..depth {
            html.push_str("</div>");
        }
        html.push_str("</body></html>");

        let (title, text) = extract_html_metadata(&html, 4000);
        assert_eq!(title, "Deep");
        assert!(text.contains("leaf-text"));
    }

    fn expected_pinned_wreq_version() -> String {
        let cargo_toml = include_str!("../Cargo.toml");
        let pat = Regex::new(r#"(?m)^wreq\s*=\s*\{[^}]*\bversion\s*=\s*"=?([^"]+)""#).unwrap();
        pat.captures(cargo_toml)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .expect("pinned wreq version must exist in Cargo.toml")
    }

    #[tokio::test]
    async fn test_healthz_and_scrape_contract() {
        let adapter_addr = spawn_test_adapter(vec![PathBuf::from("/nonexistent/cgroup")]).await;
        let (target_addr, _) = spawn_target_server().await;
        let client = Client::builder().no_proxy().build().unwrap();

        let health_resp = client
            .get(format!("http://{adapter_addr}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(health_resp.status(), 200);
        let health: serde_json::Value =
            serde_json::from_slice(&health_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(health["status"], "ok");
        assert_eq!(health["adapter"], "wreq");
        assert_eq!(health["supports_screenshots"], false);
        assert_eq!(health["tool_version"], WREQ_TOOL_VERSION);
        assert_eq!(WREQ_TOOL_VERSION, expected_pinned_wreq_version());

        let scrape_resp = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "url": format!("http://{target_addr}/redirect"),
                    "timeout_ms": 5000,
                    "capture_screenshot": true
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(scrape_resp.status(), 200);
        let parsed: ScrapeResponse = serde_json::from_slice(&scrape_resp.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed.http_status, 200);
        assert_eq!(parsed.final_url, format!("http://{target_addr}/ok"));
        assert_eq!(parsed.title, "Rust & wreq");
        assert_eq!(parsed.visible_text_sample, "Hello World Native \"Rust\" HTTP!");
        assert_eq!(parsed.content_type, "text/html; charset=utf-8");
        assert!(parsed.body_bytes > 50);
        assert_eq!(parsed.headers_subset.get("cf-ray").map(String::as_str), Some("9abc1234-LHR"));
        assert_eq!(parsed.headers_subset.get("x-kpsdk-cd").map(String::as_str), Some("custom-prefix"));
        assert!(!parsed.headers_subset.contains_key("set-cookie"));
        assert_eq!(parsed.memory_scope, PROCESS_FALLBACK_SCOPE);
        assert!(parsed.peak_memory_mb > 0.0);
        assert!(parsed.timing_ms >= 1);
        assert!(parsed.error_kind.is_empty());
        assert!(parsed.error_message.is_empty());
    }

    #[tokio::test]
    async fn test_invalid_proxy_fails_closed_without_direct_egress() {
        let adapter_addr = spawn_test_adapter(vec![PathBuf::from("/nonexistent/cgroup")]).await;
        let (target_addr, _) = spawn_target_server().await;
        let client = Client::builder().no_proxy().build().unwrap();

        let resp = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "url": format!("http://{target_addr}/ok"),
                    "proxy_url": "ftp://secretuser:secretpass@bad-proxy:9999",
                    "timeout_ms": 5000
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let parsed: ScrapeResponse = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed.http_status, 0);
        assert_eq!(parsed.error_kind, "proxy_error");
        assert!(!parsed.error_message.contains("secretuser"));
        assert!(!parsed.error_message.contains("secretpass"));
    }

    #[tokio::test]
    async fn test_concurrency_one_serializes_parallel_scrapes() {
        let adapter_addr = spawn_test_adapter(vec![PathBuf::from("/nonexistent/cgroup")]).await;
        let (target_addr, max_concurrent) = spawn_target_server().await;
        let client = Client::builder().no_proxy().build().unwrap();

        let body = serde_json::json!({
            "url": format!("http://{target_addr}/slow"),
            "timeout_ms": 5000
        })
        .to_string();

        let req1 = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(body.clone())
            .send();
        let req2 = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(body)
            .send();

        let (r1, r2) = tokio::join!(req1, req2);
        let p1: ScrapeResponse = serde_json::from_slice(&r1.unwrap().bytes().await.unwrap()).unwrap();
        let p2: ScrapeResponse = serde_json::from_slice(&r2.unwrap().bytes().await.unwrap()).unwrap();
        assert_eq!(p1.http_status, 200);
        assert_eq!(p2.http_status, 200);
        assert_eq!(
            max_concurrent.load(Ordering::SeqCst),
            1,
            "adapter must enforce strict concurrency = 1"
        );
    }

    #[tokio::test]
    async fn test_cgroup_memory_sampler_pins_to_cgroup_file() {
        let dir = env::temp_dir().join(format!("wreq-cgroup-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cgroup_file = dir.join("memory.current");
        fs::write(&cgroup_file, format!("{}\n", 24 * 1024 * 1024u64)).unwrap();

        let sampler = MemorySampler::start(&[cgroup_file.clone()], Duration::from_millis(10));
        tokio::time::sleep(Duration::from_millis(30)).await;
        fs::write(&cgroup_file, format!("{}\n", 32 * 1024 * 1024u64)).unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (peak_mb, scope) = sampler.stop().await;

        let _ = fs::remove_file(&cgroup_file);
        let _ = fs::remove_dir(&dir);

        assert_eq!(scope, DEFAULT_MEMORY_SCOPE);
        assert_eq!(peak_mb, 32.0);
    }

    #[tokio::test]
    async fn test_memory_sampler_drop_cancels_background_task() {
        let sampler = MemorySampler::start(
            &[PathBuf::from("/nonexistent/cgroup")],
            Duration::from_millis(5),
        );
        let peak_ref = Arc::clone(&sampler.peak_bytes);
        // sampler + spawned task + peak_ref == 3 strong references.
        assert_eq!(Arc::strong_count(&peak_ref), 3);

        // Simulate client disconnect dropping the scrape handler before sampler.stop().
        drop(sampler);

        for _ in 0..50 {
            if Arc::strong_count(&peak_ref) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(
            Arc::strong_count(&peak_ref),
            1,
            "dropping MemorySampler must abort and clean up its background task"
        );
    }

    #[tokio::test]
    async fn test_bad_request_and_timeout_handling() {
        let adapter_addr = spawn_test_adapter(vec![PathBuf::from("/nonexistent/cgroup")]).await;
        let (target_addr, _) = spawn_target_server().await;
        let client = Client::builder().no_proxy().build().unwrap();

        // Invalid JSON -> HTTP 400
        let bad_json = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body("{not-json")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_json.status(), 400);

        // Non-HTTP(S) target URL -> HTTP 400
        let bad_url = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(serde_json::json!({"url": "file:///etc/passwd"}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(bad_url.status(), 400);

        // Strict timeout enforcement against /slow (200ms server delay vs 50ms timeout)
        let timed_out = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "url": format!("http://{target_addr}/slow"),
                    "timeout_ms": 50
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(timed_out.status(), 200);
        let parsed: ScrapeResponse =
            serde_json::from_slice(&timed_out.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed.http_status, 0);
        assert_eq!(parsed.error_kind, "timeout");
    }

    #[tokio::test]
    async fn test_http_proxy_routes_with_decoded_basic_auth() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Minimal loopback HTTP proxy that verifies Proxy-Authorization Basic header
        // matches decoded user:p@ss:word and responds with an HTML page.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let saw_auth = Arc::new(AtomicBool::new(false));
        let saw_auth_task = Arc::clone(&saw_auth);

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = proxy_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                // Base64("proxyuser:p@ss:word") == "cHJveHl1c2VyOnBAc3M6d29yZA=="
                let has_exact_auth = req_text.lines().any(|line| {
                    if let Some((name, val)) = line.split_once(':') {
                        name.trim().eq_ignore_ascii_case("proxy-authorization")
                            && val.trim() == "Basic cHJveHl1c2VyOnBAc3M6d29yZA=="
                    } else {
                        false
                    }
                });
                if has_exact_auth {
                    saw_auth_task.store(true, Ordering::SeqCst);
                }
                let body = "<html><head><title>Via Proxy</title></head><body>Proxied OK</body></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let adapter_addr = spawn_test_adapter(vec![PathBuf::from("/nonexistent/cgroup")]).await;
        let client = Client::builder().no_proxy().build().unwrap();
        let proxy_url = format!("http://proxyuser:p%40ss%3Aword@{proxy_addr}");

        let resp = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "url": "http://example.invalid/test",
                    "proxy_url": proxy_url,
                    "timeout_ms": 5000
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let parsed: ScrapeResponse = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed.http_status, 200);
        assert_eq!(parsed.title, "Via Proxy");
        assert_eq!(parsed.visible_text_sample, "Proxied OK");
        assert!(
            saw_auth.load(Ordering::SeqCst),
            "proxy must receive decoded Basic auth header for percent-encoded credentials"
        );
    }

    #[tokio::test]
    async fn test_uppercase_socks_proxy_never_falls_back_to_direct_egress() {
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let direct_hits_handler = Arc::clone(&direct_hits);

        let target_app = Router::new().route(
            "/secret",
            get(move || {
                let hits = Arc::clone(&direct_hits_handler);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "<html><body>direct-bypass</body></html>")
                }
            }),
        );
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(target_listener, target_app).await.unwrap();
        });

        // Reserve and immediately close a local port so SOCKS5 connect is deterministically refused.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_proxy_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let adapter_addr = spawn_test_adapter(vec![PathBuf::from("/nonexistent/cgroup")]).await;
        let client = Client::builder().no_proxy().build().unwrap();

        let resp = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "url": format!("http://{target_addr}/secret"),
                    "proxy_url": format!("SOCKS5://user:pass@{closed_proxy_addr}"),
                    "timeout_ms": 3000
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let parsed: ScrapeResponse = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed.http_status, 0);
        assert!(
            !parsed.error_kind.is_empty(),
            "uppercase SOCKS5 proxy to unreachable port must fail"
        );
        assert_eq!(
            direct_hits.load(Ordering::SeqCst),
            0,
            "uppercase SOCKS5 proxy must never fall back to direct egress"
        );
    }

    #[tokio::test]
    async fn test_proxied_http_407_classified_as_proxy_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = proxy_listener.accept().await {
                let mut buf = vec![0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let adapter_addr = spawn_test_adapter(vec![PathBuf::from("/nonexistent/cgroup")]).await;
        let client = Client::builder().no_proxy().build().unwrap();

        let resp = client
            .post(format!("http://{adapter_addr}/scrape"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "url": "http://example.invalid/protected",
                    "proxy_url": format!("http://baduser:badpass@{proxy_addr}"),
                    "timeout_ms": 5000
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let parsed: ScrapeResponse = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(parsed.http_status, 0);
        assert_eq!(parsed.error_kind, "proxy_error");
        assert!(!parsed.error_message.contains("baduser"));
        assert!(!parsed.error_message.contains("badpass"));
    }
}
