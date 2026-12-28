//! Explicit Online-Only Web Research engine with:
//! - Hard Air-Gap enforcement (`OfflineLocked` never constructs an HTTP client)
//! - SSRF protection (permanently blocks loopback, link-local, RFC1918 private IPs, `.local`)
//! - Configurable domain allowlist & denylist (denylist always takes strict precedence)
//! - Bounded in-memory TTL cache
//! - Pure-Rust HTML-to-text sanitization + `SecretRedactor` + mandatory `TaintSource::WebPage`

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use jarvis_core::{NetworkMode, TaintSource, TaintState};
use jarvis_security::SecretRedactor;
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_EXCERPT_CHARS: usize = 6000;

#[derive(Debug, Error)]
pub enum ResearchError {
    #[error("web research disabled while Air-Gap (OfflineLocked) is active")]
    OfflineLocked,
    #[error("invalid research URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error("unsupported URL scheme '{0}' (only http/https permitted)")]
    UnsupportedScheme(String),
    #[error("SSRF protection blocked private or loopback host '{0}'")]
    PrivateHostBlocked(String),
    #[error("domain '{0}' is blocked by denylist")]
    DomainDenied(String),
    #[error("domain '{0}' is not in the active allowlist")]
    DomainNotAllowed(String),
    #[error("HTTP research transport error: {0}")]
    Transport(#[from] reqwest::Error),
}

#[derive(Debug, Clone, Default)]
pub struct DomainPolicy {
    pub allowlist: Option<HashSet<String>>,
    pub denylist: HashSet<String>,
}

impl DomainPolicy {
    pub fn validate(&self, raw_url: &str, mode: NetworkMode) -> Result<(Url, String), ResearchError> {
        if mode != NetworkMode::OnlineExplicit {
            return Err(ResearchError::OfflineLocked);
        }
        let parsed = Url::parse(raw_url)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ResearchError::UnsupportedScheme(parsed.scheme().to_owned()));
        }

        // SSRF Guard: block loopback, link-local (169.254.169.254), RFC1918 private ranges, `.local`.
        match parsed.host() {
            Some(Host::Ipv4(ip)) => {
                if ip.is_loopback()
                    || ip.is_private()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_broadcast()
                {
                    return Err(ResearchError::PrivateHostBlocked(ip.to_string()));
                }
            }
            Some(Host::Ipv6(ip)) => {
                if ip.is_loopback() || ip.is_unspecified() || is_private_ipv6(ip) {
                    return Err(ResearchError::PrivateHostBlocked(ip.to_string()));
                }
            }
            Some(Host::Domain(d)) => {
                let lower = d.to_ascii_lowercase();
                if lower == "localhost"
                    || lower.ends_with(".local")
                    || lower.ends_with(".internal")
                    || lower.ends_with(".localhost")
                {
                    return Err(ResearchError::PrivateHostBlocked(lower));
                }
                if let Ok(ip) = lower.parse::<IpAddr>()
                    && is_private_ip(ip)
                {
                    return Err(ResearchError::PrivateHostBlocked(lower));
                }
            }
            None => return Err(ResearchError::PrivateHostBlocked("<missing>".to_owned())),
        }

        let domain = parsed
            .host_str()
            .unwrap_or_default()
            .to_ascii_lowercase();

        if self.denylist.contains(&domain) {
            return Err(ResearchError::DomainDenied(domain));
        }
        if let Some(allowed) = &self.allowlist
            && !allowed.is_empty()
            && !allowed.contains(&domain)
        {
            return Err(ResearchError::DomainNotAllowed(domain));
        }

        Ok((parsed, domain))
    }
}

fn is_private_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    // Unique local (fc00::/7) or link-local (fe80::/10)
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || is_private_ipv6(v6),
    }
}

/// Every web payload is wrapped as untrusted data and automatically taints the current turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UntrustedWebDocument {
    pub source_url: String,
    pub domain: String,
    pub title: String,
    pub fetched_at: DateTime<Utc>,
    pub raw_excerpt: String,
    pub from_cache: bool,
}

impl UntrustedWebDocument {
    pub fn apply_taint(&self, taint: &mut TaintState) {
        taint.mark_tainted(TaintSource::WebPage {
            domain: self.domain.clone(),
        });
    }
}

struct CachedEntry {
    doc: UntrustedWebDocument,
    inserted_at: Instant,
}

/// Online-only research engine with bounded TTL cache and strict Air-Gap isolation.
/// Holds NO persistent network client when idle or offline.
pub struct OnlineResearchEngine {
    cache: Mutex<HashMap<String, CachedEntry>>,
    cache_ttl: Duration,
    request_timeout: Duration,
}

impl Default for OnlineResearchEngine {
    fn default() -> Self {
        Self::new(Duration::from_secs(900), Duration::from_secs(12))
    }
}

/// Single live news / web search hit extracted strictly when `OnlineExplicit` is active.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    pub title: String,
    pub source: String,
    pub published: String,
    pub link: String,
}

impl OnlineResearchEngine {
    /// Fetches real-time news headlines via Google News RSS (zero API key, strict Air-Gap gate).
    /// Automatically marks results untrusted so the daemon taints the turn.
    pub async fn search_live_news(
        &self,
        query: &str,
        mode: NetworkMode,
    ) -> Result<Vec<SearchHit>, ResearchError> {
        if mode != NetworkMode::OnlineExplicit {
            return Err(ResearchError::OfflineLocked);
        }
        let trimmed = query.trim();
        let rss_url = if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("top")
            || trimmed.eq_ignore_ascii_case("news")
        {
            "https://news.google.com/rss?hl=de&gl=CH&ceid=CH:de".to_owned()
        } else {
            let encoded: String = url::form_urlencoded::byte_serialize(trimmed.as_bytes()).collect();
            format!("https://news.google.com/rss/search?q={encoded}&hl=de&gl=CH&ceid=CH:de")
        };

        let client = reqwest::Client::builder()
            .timeout(self.request_timeout)
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("JARVIS-LocalResearch/0.2 (explicit-user-request)")
            .build()?;

        let xml = client
            .get(&rss_url)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;

        Ok(parse_rss_items(&xml, 8))
    }

    #[must_use]
    pub fn new(cache_ttl: Duration, request_timeout: Duration) -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            cache_ttl,
            request_timeout,
        }
    }

    /// Fetches, sanitizes, redacts, and wraps a web page strictly when `OnlineExplicit` is active.
    pub async fn fetch(
        &self,
        raw_url: &str,
        mode: NetworkMode,
        policy: &DomainPolicy,
    ) -> Result<UntrustedWebDocument, ResearchError> {
        // Hard Air-Gap & SSRF/Domain gate BEFORE any cache hit or HTTP client creation.
        let (parsed, domain) = policy.validate(raw_url, mode)?;
        let cache_key = parsed.as_str().to_owned();

        if let Ok(guard) = self.cache.lock()
            && let Some(entry) = guard.get(&cache_key)
            && entry.inserted_at.elapsed() < self.cache_ttl
        {
            let mut cached = entry.doc.clone();
            cached.from_cache = true;
            return Ok(cached);
        }

        // Construct ephemeral HTTP client ONLY inside verified `OnlineExplicit` branch.
        let client = reqwest::Client::builder()
            .timeout(self.request_timeout)
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("JARVIS-LocalResearch/0.1 (explicit-user-request)")
            .build()?;

        let response = client.get(parsed.clone()).send().await?.error_for_status()?;
        let raw_bytes = response.bytes().await?;
        let bounded = if raw_bytes.len() > MAX_RESPONSE_BYTES {
            &raw_bytes[..MAX_RESPONSE_BYTES]
        } else {
            &raw_bytes[..]
        };
        let html = String::from_utf8_lossy(bounded);
        let (title, cleaned_text) = extract_clean_text(&html);
        let redacted = SecretRedactor::redact(&cleaned_text);
        let excerpt: String = redacted.chars().take(MAX_EXCERPT_CHARS).collect();

        let doc = UntrustedWebDocument {
            source_url: parsed.to_string(),
            domain,
            title,
            fetched_at: Utc::now(),
            raw_excerpt: excerpt,
            from_cache: false,
        };

        if let Ok(mut guard) = self.cache.lock() {
            if guard.len() >= 64 {
                guard.clear();
            }
            guard.insert(
                cache_key,
                CachedEntry {
                    doc: doc.clone(),
                    inserted_at: Instant::now(),
                },
            );
        }

        Ok(doc)
    }
}

/// Strips `<script>`, `<style>`, comments, and HTML tags to isolate readable untrusted text.
#[must_use]
pub fn extract_clean_text(html: &str) -> (String, String) {
    static TITLE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SCRIPT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static STYLE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TAG_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static WS_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").ok());
    let script_re =
        SCRIPT_RE.get_or_init(|| Regex::new(r"(?is)<(script|noscript)[^>]*>.*?</(script|noscript)>").ok());
    let style_re = STYLE_RE.get_or_init(|| Regex::new(r"(?is)<style[^>]*>.*?</style>").ok());
    let tag_re = TAG_RE.get_or_init(|| Regex::new(r"(?is)<[^>]+>").ok());
    let ws_re = WS_RE.get_or_init(|| Regex::new(r"[ \t\r\n]+").ok());

    let title = title_re
        .as_ref()
        .and_then(|r| r.captures(html))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Untitled Web Document".to_owned());

    let mut body = html.to_owned();
    if let Some(r) = script_re {
        body = r.replace_all(&body, " ").into_owned();
    }
    if let Some(r) = style_re {
        body = r.replace_all(&body, " ").into_owned();
    }
    if let Some(r) = tag_re {
        body = r.replace_all(&body, " ").into_owned();
    }
    if let Some(r) = ws_re {
        body = r.replace_all(&body, " ").into_owned();
    }

    (title, body.trim().to_owned())
}

/// Parses `<item>` headlines cleanly out of an RSS 2.0 XML feed without unsafe code.
#[must_use]
pub fn parse_rss_items(xml: &str, max_items: usize) -> Vec<SearchHit> {
    static ITEM_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TITLE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static LINK_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static DATE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SRC_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let item_re = ITEM_RE.get_or_init(|| Regex::new(r"(?is)<item>(.*?)</item>").ok());
    let title_re = TITLE_RE.get_or_init(|| Regex::new(r"(?is)<title>(.*?)</title>").ok());
    let link_re = LINK_RE.get_or_init(|| Regex::new(r"(?is)<link>(.*?)</link>").ok());
    let date_re = DATE_RE.get_or_init(|| Regex::new(r"(?is)<pubDate>(.*?)</pubDate>").ok());
    let src_re = SRC_RE.get_or_init(|| Regex::new(r"(?is)<source[^>]*>(.*?)</source>").ok());

    let Some(item_rx) = item_re.as_ref() else {
        return Vec::new();
    };

    let clean = |s: &str| {
        SecretRedactor::redact(
            &s.replace("<![CDATA[", "")
                .replace("]]>", "")
                .replace("&amp;", "&")
                .replace("&quot;", "\"")
                .replace("&#39;", "'"),
        )
        .trim()
        .to_owned()
    };

    let mut out = Vec::new();
    for cap in item_rx.captures_iter(xml).take(max_items) {
        let block = cap.get(1).map_or("", |m| m.as_str());
        let title = title_re
            .as_ref()
            .and_then(|r| r.captures(block))
            .and_then(|c| c.get(1))
            .map_or_else(String::new, |m| clean(m.as_str()));
        if title.is_empty() {
            continue;
        }
        let link = link_re
            .as_ref()
            .and_then(|r| r.captures(block))
            .and_then(|c| c.get(1))
            .map_or_else(String::new, |m| clean(m.as_str()));
        let published = date_re
            .as_ref()
            .and_then(|r| r.captures(block))
            .and_then(|c| c.get(1))
            .map_or_else(String::new, |m| clean(m.as_str()));
        let source = src_re
            .as_ref()
            .and_then(|r| r.captures(block))
            .and_then(|c| c.get(1))
            .map_or_else(|| "News".to_owned(), |m| clean(m.as_str()));
        out.push(SearchHit {
            title,
            source,
            published,
            link,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rss_parser_extracts_news_items_cleanly() {
        let xml = "<rss><channel><item><title><![CDATA[Swiss AI Breakthrough]]></title><link>https://example.ch/news</link><pubDate>Mon, 28 Dec 2026</pubDate><source>SRF</source></item></channel></rss>";
        let hits = parse_rss_items(xml, 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "Swiss AI Breakthrough");
        assert_eq!(hits[0].source, "SRF");
    }

    #[test]
    fn research_is_hard_blocked_offline() {
        let policy = DomainPolicy::default();
        assert!(matches!(
            policy.validate("https://docs.rs", NetworkMode::OfflineLocked),
            Err(ResearchError::OfflineLocked)
        ));
    }

    #[test]
    fn ssrf_guard_blocks_loopback_and_cloud_metadata_ips() {
        let policy = DomainPolicy::default();
        assert!(matches!(
            policy.validate("http://127.0.0.1:11434/api/tags", NetworkMode::OnlineExplicit),
            Err(ResearchError::PrivateHostBlocked(_))
        ));
        assert!(matches!(
            policy.validate("http://169.254.169.254/latest/meta-data", NetworkMode::OnlineExplicit),
            Err(ResearchError::PrivateHostBlocked(_))
        ));
        assert!(matches!(
            policy.validate("https://printer.local/admin", NetworkMode::OnlineExplicit),
            Err(ResearchError::PrivateHostBlocked(_))
        ));
    }

    #[test]
    fn html_sanitizer_strips_scripts_and_taints_turn() {
        let html = "<html><head><title>Rust Docs</title><style>body{color:red}</style></head><body><script>alert(1)</script><p>Hello Rustacean</p></body></html>";
        let (title, text) = extract_clean_text(html);
        assert_eq!(title, "Rust Docs");
        assert!(!text.contains("alert(1)"));
        assert!(!text.contains("color:red"));
        assert!(text.contains("Hello Rustacean"));

        let doc = UntrustedWebDocument {
            source_url: "https://docs.rs".to_owned(),
            domain: "docs.rs".to_owned(),
            title,
            fetched_at: Utc::now(),
            raw_excerpt: text,
            from_cache: false,
        };
        let mut taint = TaintState::clean();
        doc.apply_taint(&mut taint);
        assert!(taint.is_tainted());
    }
}
