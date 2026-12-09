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

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::error::Error as StdError;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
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
use html5ever::interface::{
    Attribute, ElemName, ElementFlags, NodeOrText, QuirksMode, TreeSink,
};
use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::TreeBuilderOpts;
use html5ever::{LocalName, Namespace, ParseOpts, QualName, ns, parse_document};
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
const IGNORED_HTML_LOCAL_NAMES: &[&str] = &[
    "script",
    "style",
    "noscript",
    "template",
    "svg",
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

    fn push_str(&mut self, input: &str) {
        for ch in input.chars() {
            if self.is_full() {
                break;
            }
            self.push_char(ch);
        }
    }

    fn finish(self) -> String {
        self.buf
    }
}

struct MetadataNode {
    id: usize,
    name: Option<QualName>,
    self_ignored: bool,
    is_html_title: bool,
    mathml_integration_point: bool,
    inherited_ignored: Cell<bool>,
    parent_ignored: Cell<bool>,
    has_parent: Cell<bool>,
    template_contents: Option<Rc<MetadataNode>>,
}

impl MetadataNode {
    fn is_ignored(&self) -> bool {
        self.self_ignored || self.inherited_ignored.get()
    }
}

#[derive(Debug)]
struct MetadataElemName<'a>(&'a QualName);

impl ElemName for MetadataElemName<'_> {
    fn ns(&self) -> &Namespace {
        &self.0.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.0.local
    }
}

struct MetadataSinkState {
    title: NormalizedCollector,
    text: NormalizedCollector,
    title_done: bool,
    last_text_parent_id: Option<usize>,
}

/// Zero-DOM WHATWG HTML5 streaming TreeSink that collects only `<title>` and
/// normalized visible text while discarding ignored subtrees (`script`, `style`,
/// `noscript`, `template`, `svg`, `iframe`, `noembed`, `noframes`).
struct MetadataSink {
    next_id: Cell<usize>,
    document: Rc<MetadataNode>,
    state: Rc<RefCell<MetadataSinkState>>,
}

impl MetadataSink {
    fn new(max_text_chars: usize) -> (Self, Rc<RefCell<MetadataSinkState>>) {
        let document = Rc::new(MetadataNode {
            id: 0,
            name: None,
            self_ignored: false,
            is_html_title: false,
            mathml_integration_point: false,
            inherited_ignored: Cell::new(false),
            parent_ignored: Cell::new(false),
            has_parent: Cell::new(false),
            template_contents: None,
        });
        let state = Rc::new(RefCell::new(MetadataSinkState {
            title: NormalizedCollector::new(MAX_TITLE_CHARS),
            text: NormalizedCollector::new(max_text_chars),
            title_done: false,
            last_text_parent_id: None,
        }));
        (
            Self {
                next_id: Cell::new(1),
                document,
                state: Rc::clone(&state),
            },
            state,
        )
    }

    fn alloc_id(&self) -> usize {
        let id = self.next_id.get();
        self.next_id.set(id + 1);
        id
    }

    fn record_text(&self, parent_id: Option<usize>, ignored: bool, is_title: bool, chunk: &str) {
        if ignored || chunk.is_empty() {
            return;
        }
        let mut st = self.state.borrow_mut();
        if is_title {
            st.title.push_str(chunk);
            if st.title.is_full() {
                st.title_done = true;
            }
        } else {
            if st.last_text_parent_id != parent_id {
                st.text.push_space();
                st.last_text_parent_id = parent_id;
            }
            st.text.push_str(chunk);
        }
    }
}

impl TreeSink for MetadataSink {
    type Handle = Rc<MetadataNode>;
    type Output = ();
    type ElemName<'a> = MetadataElemName<'a>;

    fn finish(self) -> Self::Output {}

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> Self::Handle {
        Rc::clone(&self.document)
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        MetadataElemName(
            target
                .name
                .as_ref()
                .expect("elem_name called on non-element node"),
        )
    }

    fn create_element(
        &self,
        name: QualName,
        _attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Self::Handle {
        let is_svg_ns = name.ns == ns!(svg);
        let is_html_ns = name.ns == ns!(html);
        let local = name.local.as_ref();
        let self_ignored = is_svg_ns || (is_html_ns && IGNORED_HTML_LOCAL_NAMES.contains(&local));
        let is_html_title = is_html_ns && local == "title";
        let template_contents = if flags.template || (is_html_ns && local == "template") {
            Some(Rc::new(MetadataNode {
                id: self.alloc_id(),
                name: None,
                self_ignored: true,
                is_html_title: false,
                mathml_integration_point: false,
                inherited_ignored: Cell::new(true),
                parent_ignored: Cell::new(true),
                has_parent: Cell::new(false),
                template_contents: None,
            }))
        } else {
            None
        };
        Rc::new(MetadataNode {
            id: self.alloc_id(),
            name: Some(name),
            self_ignored,
            is_html_title,
            mathml_integration_point: flags.mathml_annotation_xml_integration_point,
            inherited_ignored: Cell::new(self_ignored),
            parent_ignored: Cell::new(false),
            has_parent: Cell::new(false),
            template_contents,
        })
    }

    fn create_comment(&self, _text: StrTendril) -> Self::Handle {
        Rc::new(MetadataNode {
            id: self.alloc_id(),
            name: None,
            self_ignored: true,
            is_html_title: false,
            mathml_integration_point: false,
            inherited_ignored: Cell::new(true),
            parent_ignored: Cell::new(false),
            has_parent: Cell::new(false),
            template_contents: None,
        })
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> Self::Handle {
        Rc::new(MetadataNode {
            id: self.alloc_id(),
            name: None,
            self_ignored: true,
            is_html_title: false,
            mathml_integration_point: false,
            inherited_ignored: Cell::new(true),
            parent_ignored: Cell::new(false),
            has_parent: Cell::new(false),
            template_contents: None,
        })
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        let parent_ignored = parent.is_ignored();
        match child {
            NodeOrText::AppendText(tendril) => {
                self.record_text(Some(parent.id), parent_ignored, parent.is_html_title, &tendril);
            }
            NodeOrText::AppendNode(node) => {
                node.has_parent.set(true);
                node.parent_ignored.set(parent_ignored);
                if parent_ignored {
                    node.inherited_ignored.set(true);
                } else if !parent.is_html_title && !node.is_ignored() {
                    let mut st = self.state.borrow_mut();
                    st.text.push_space();
                    st.last_text_parent_id = None;
                }
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        if element.has_parent.get() {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
    }

    fn pop(&self, node: &Self::Handle) {
        if node.is_ignored() {
            return;
        }
        let mut st = self.state.borrow_mut();
        if node.is_html_title {
            st.title_done = true;
        } else {
            st.text.push_space();
            st.last_text_parent_id = None;
        }
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        target
            .template_contents
            .clone()
            .expect("get_template_contents called on non-template node")
    }

    fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
        Rc::ptr_eq(x, y)
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        let parent_ignored = sibling.parent_ignored.get();
        match new_node {
            NodeOrText::AppendText(tendril) => {
                self.record_text(None, parent_ignored, false, &tendril);
            }
            NodeOrText::AppendNode(node) => {
                node.has_parent.set(true);
                node.parent_ignored.set(parent_ignored);
                if parent_ignored {
                    node.inherited_ignored.set(true);
                } else if !node.is_ignored() {
                    let mut st = self.state.borrow_mut();
                    st.text.push_space();
                    st.last_text_parent_id = None;
                }
            }
        }
    }

    fn add_attrs_if_missing(&self, _target: &Self::Handle, _attrs: Vec<Attribute>) {}

    fn remove_from_parent(&self, target: &Self::Handle) {
        target.has_parent.set(false);
    }

    fn reparent_children(&self, _node: &Self::Handle, _new_parent: &Self::Handle) {}

    fn is_mathml_annotation_xml_integration_point(&self, handle: &Self::Handle) -> bool {
        handle.mathml_integration_point
    }
}

fn next_utf8_chunk_end(s: &str, start: usize, max_bytes: usize) -> usize {
    let target = (start + max_bytes).min(s.len());
    if target >= s.len() {
        return s.len();
    }
    let mut end = target;
    while end > start && !s.is_char_boundary(end) {
        end -= 1;
    }
    if end == start {
        // Single multibyte char larger than max_bytes (cannot happen for 4 KiB).
        s[start..]
            .chars()
            .next()
            .map(|c| start + c.len_utf8())
            .unwrap_or(s.len())
    } else {
        end
    }
}

/// Streaming, WHATWG HTML5 spec-compliant, deadline-checked `<title>` and visible
/// text extractor powered by `html5ever`. Feeds fixed 4 KiB UTF-8 chunks directly on
/// the attempt's own task so parsing can NEVER outlive the scrape deadline or overlap
/// with the next request.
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

    let (sink, shared_state) = MetadataSink::new(max_text_chars);
    let opts = ParseOpts {
        tree_builder: TreeBuilderOpts {
            scripting_enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut parser = parse_document(sink, opts);

    let mut offset = 0;
    let mut stopped_early = false;
    while offset < html_text.len() {
        if offset > 0 && is_expired() {
            return Err(DeadlineExceeded);
        }
        {
            let st = shared_state.borrow();
            if st.title_done && st.text.is_full() {
                stopped_early = true;
                break;
            }
        }
        let end = next_utf8_chunk_end(html_text, offset, DEADLINE_CHECK_STRIDE_BYTES);
        parser.process(StrTendril::from(&html_text[offset..end]));
        offset = end;
    }

    if is_expired() {
        return Err(DeadlineExceeded);
    }

    if stopped_early {
        drop(parser);
    } else {
        parser.finish();
        if is_expired() {
            return Err(DeadlineExceeded);
        }
    }

    let final_state = Rc::try_unwrap(shared_state)
        .ok()
        .expect("MetadataSink must be dropped after parser cleanup")
        .into_inner();
    Ok((final_state.title.finish(), final_state.text.finish()))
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
        // Per WHATWG HTML5 "in body", literal NUL is dropped while &#0;/&#x00; decode to U+FFFD.
        assert_eq!(text, "Body\u{FFFD}\u{FFFD}Text");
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

        // SVG <desc> CDATA containing '>' and '<style/>' must be consumed by WHATWG SVG
        // CDATA rules without hiding following page content.
        let html_svg_cdata =
            "<!doctype html><html><body><svg><desc><![CDATA[Use > and <style/>]]></desc></svg><main>Article</main></body></html>";
        let (_, text_svg_cdata) = extract_html_metadata(html_svg_cdata, 4000);
        assert_eq!(text_svg_cdata, "Article");

        // Paragraph closing boundaries without pop() must still separate sibling text.
        let (_, text_para) = extract_html_metadata("<p>First</p>Second", 4000);
        assert_eq!(text_para, "First Second");

        // MathML <annotation-xml encoding="text/html"> is an HTML integration point:
        // <style> inside it is HTML and must not leak CSS into visible text.
        let html_mathml = "<!doctype html><html><body><math><annotation-xml encoding=\"text/html\"><style>.x{color:red}</style><p>MathHTML</p></annotation-xml></math><main>Article</main></body></html>";
        let (_, text_mathml) = extract_html_metadata(html_mathml, 4000);
        assert!(
            !text_mathml.contains("color:red"),
            "MathML HTML integration <style> leaked into text: {text_mathml}"
        );
        assert_eq!(text_mathml, "MathHTML Article");

        // A late <title> split across a 4 KiB chunk boundary after body text is full
        // must not be truncated by early exit before </title> closes.
        let prefix = format!("<!doctype html><html><body>{}</body>", "x".repeat(4_080));
        let pad_len = DEADLINE_CHECK_STRIDE_BYTES.saturating_sub(prefix.len() % DEADLINE_CHECK_STRIDE_BYTES);
        let html_split_title = format!(
            "{}{}<title>SplitTitleComplete</title></html>",
            prefix,
            " ".repeat(pad_len.saturating_sub(8))
        );
        let (split_title, _) = extract_html_metadata(&html_split_title, 4000);
        assert_eq!(split_title, "SplitTitleComplete");

        // Expiry right after parser.finish() must still return DeadlineExceeded.
        let mut finish_checks = 0usize;
        let mut expire_after_finish = || {
            finish_checks += 1;
            // Entry check (1), post-loop check (2), post-finish check (3 -> expire).
            finish_checks >= 3
        };
        assert_eq!(
            extract_html_metadata_with_clock("<html><body>Hi</body></html>", 4000, &mut expire_after_finish),
            Err(DeadlineExceeded)
        );
        assert_eq!(finish_checks, 3);

        // Custom elements sharing a raw/foreign tag prefix must not trigger <style>/<svg> skipping.
        let html_custom =
            "<!doctype html><html><body><style_theme-banner>Banner</style_theme-banner><svg_icon-panel>Icon</svg_icon-panel><main>Article</main></body></html>";
        let (_, text_custom) = extract_html_metadata(html_custom, 4000);
        assert_eq!(text_custom, "Banner Icon Article");
    }

    #[test]
    fn test_mid_scan_deadline_expiry_aborts_every_inner_loop() {
        // Each 32 KiB input spans 8 streaming 4 KiB chunks. Requiring >= 4 clock calls
        // to expire proves the streaming chunk loop aborts mid-parse (chunk 3 of 8)
        // rather than scanning the entire document before checking the deadline.
        let cases: Vec<(&str, String)> = vec![
            ("plain-text-run", "a".repeat(32_768)),
            ("whitespace-run", " ".repeat(32_768)),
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
            (
                "long-svg-cdata",
                format!("<svg><desc><![CDATA[{}]]></desc></svg>", "x".repeat(32_768)),
            ),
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
