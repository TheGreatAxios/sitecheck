use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use reqwest::Client;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue, LOCATION};
use reqwest::redirect::Policy;
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::check::{CheckError, MAX_HTML_BODY_BYTES, MAX_TEXT_BODY_BYTES, read_body_limited};

const USER_AGENT: &str = concat!("sitecheck/", env!("CARGO_PKG_VERSION"));
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REDIRECTS: usize = 10;
const MAX_DOH_BODY_BYTES: usize = 256 * 1024;
const CLOUDFLARE_DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";
const GOOGLE_DOH_ENDPOINT: &str = "https://dns.google/resolve";

pub(crate) fn must_selector(css: &str) -> Selector {
    Selector::parse(css).unwrap_or_else(|err| panic!("invalid static CSS selector `{css}`: {err}"))
}

static SEL_TITLE: LazyLock<Selector> = LazyLock::new(|| must_selector("title"));
static SEL_HTML: LazyLock<Selector> = LazyLock::new(|| must_selector("html"));
static SEL_META: LazyLock<Selector> = LazyLock::new(|| must_selector("meta"));
static SEL_CANONICAL: LazyLock<Selector> = LazyLock::new(|| must_selector("link[rel]"));
static SEL_JSON_LD: LazyLock<Selector> =
    LazyLock::new(|| must_selector(r#"script[type="application/ld+json"]"#));
static SEL_BODY: LazyLock<Selector> = LazyLock::new(|| must_selector("body"));
static SEL_MAIN: LazyLock<Selector> = LazyLock::new(|| must_selector(r#"main, [role="main"]"#));

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHop {
    pub url: String,
    pub status: u16,
    pub location: String,
}

#[derive(Debug, Clone)]
pub struct SiteSnapshot {
    pub requested_url: Url,
    pub final_url: Url,
    pub status: u16,
    pub redirect_chain: Vec<RedirectHop>,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub elapsed_ms: u64,
    pub html: Html,
}

impl SiteSnapshot {
    #[must_use]
    pub fn new(
        requested_url: Url,
        final_url: Url,
        status: u16,
        redirect_chain: Vec<RedirectHop>,
        headers: Vec<(String, String)>,
        body: String,
        elapsed_ms: u64,
    ) -> Self {
        let html = Html::parse_document(&body);
        Self {
            requested_url,
            final_url,
            status,
            redirect_chain,
            headers,
            body,
            elapsed_ms,
            html,
        }
    }

    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[must_use]
    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    #[must_use]
    pub fn host(&self) -> Option<&str> {
        self.final_url.host_str()
    }

    #[must_use]
    pub fn is_https(&self) -> bool {
        self.final_url.scheme().eq_ignore_ascii_case("https")
    }

    #[must_use]
    pub fn origin_url(&self) -> Option<Url> {
        let mut origin = self.final_url.clone();
        origin.set_path("/");
        origin.set_query(None);
        origin.set_fragment(None);
        Some(origin)
    }

    #[must_use]
    pub fn title(&self) -> Option<String> {
        self.html
            .select(&SEL_TITLE)
            .next()
            .map(|el| el.text().collect::<String>().trim().to_owned())
            .filter(|t| !t.is_empty())
    }

    #[must_use]
    pub fn html_lang(&self) -> Option<String> {
        self.html
            .select(&SEL_HTML)
            .next()
            .and_then(|el| el.value().attr("lang"))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    #[must_use]
    pub fn meta_tags(&self) -> BTreeMap<String, String> {
        let mut tags = BTreeMap::new();
        for el in self.html.select(&SEL_META) {
            let val = el.value();
            let key = val.attr("name").or_else(|| val.attr("property"));
            if let (Some(k), Some(content)) = (key, val.attr("content")) {
                let norm = k.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    tags.entry(norm)
                        .or_insert_with(|| content.trim().to_owned());
                }
            }
        }
        tags
    }

    #[must_use]
    pub fn canonicals(&self) -> Vec<String> {
        let mut out = Vec::new();
        for el in self.html.select(&SEL_CANONICAL) {
            let val = el.value();
            let is_canonical = val.attr("rel").is_some_and(|rel| {
                rel.split_whitespace()
                    .any(|tok| tok.eq_ignore_ascii_case("canonical"))
            });
            if is_canonical
                && let Some(href) = val.attr("href")
                && !href.trim().is_empty()
            {
                out.push(href.trim().to_owned());
            }
        }
        out
    }

    #[must_use]
    pub fn json_ld_blocks(&self) -> Vec<String> {
        self.html
            .select(&SEL_JSON_LD)
            .map(|el| el.text().collect::<String>().trim().to_owned())
            .filter(|raw| !raw.is_empty())
            .collect()
    }

    #[must_use]
    pub fn has_main_landmark(&self) -> bool {
        self.html.select(&SEL_MAIN).next().is_some()
    }

    #[must_use]
    pub fn visible_word_count(&self) -> usize {
        let Some(body) = self.html.select(&SEL_BODY).next() else {
            return 0;
        };
        let mut words = 0usize;
        for node in body.descendants() {
            if let Some(text) = node.value().as_text() {
                let hidden = node.ancestors().any(|anc| {
                    anc.value().as_element().is_some_and(|el| {
                        matches!(
                            el.name().to_ascii_lowercase().as_str(),
                            "script" | "style" | "noscript" | "svg" | "template"
                        )
                    })
                });
                if !hidden {
                    words += text.split_whitespace().count();
                }
            }
        }
        words
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextFetch {
    pub final_url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[must_use]
pub fn is_forbidden_hostname(hostname: &str) -> bool {
    let lower = hostname.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    let tld = lower.rsplit('.').next().unwrap_or("");
    let has_dot = lower.contains('.');

    lower == "localhost"
        || (has_dot && matches!(tld, "localhost" | "local" | "internal" | "localdomain"))
        || lower == "metadata.google.internal"
}

#[must_use]
pub const fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 0.0.0.0/8, 100.64.0.0/10 (CGNAT / cloud metadata), 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4
    if octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || octets[0] >= 240
    {
        return true;
    }

    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_documentation()
}

#[must_use]
pub fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }

    if let Some(v4) = ip.to_ipv4_mapped().or_else(|| ip.to_ipv4()) {
        return is_forbidden_ipv4(v4);
    }

    let segs = ip.segments();
    // NAT64 well-known prefix 64:ff9b::/96 embeds IPv4 in the final 32 bits.
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let v4 = Ipv4Addr::new(
            u8::try_from(segs[6] >> 8).unwrap_or(0),
            u8::try_from(segs[6] & 0xff).unwrap_or(0),
            u8::try_from(segs[7] >> 8).unwrap_or(0),
            u8::try_from(segs[7] & 0xff).unwrap_or(0),
        );
        return is_forbidden_ipv4(v4);
    }

    // Local NAT64 (64:ff9b:1::/48), 6to4 (2002::/16), ULA (fc00::/7),
    // link-local (fe80::/10), deprecated site-local (fec0::/10), docs (2001:db8::/32).
    (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001)
        || segs[0] == 0x2002
        || (segs[0] & 0xfe00) == 0xfc00
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xffc0) == 0xfec0
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

pub fn validate_public_url(url: &Url) -> Result<(), CheckError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(CheckError::Config(format!(
            "unsupported URL scheme `{}` in `{url}`",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CheckError::Config(
            "embedded URL credentials are not allowed".to_owned(),
        ));
    }
    let Some(host) = url.host() else {
        return Err(CheckError::Config(format!("URL `{url}` is missing a host")));
    };

    match host {
        Host::Ipv4(v4) if is_forbidden_ipv4(v4) => Err(CheckError::Config(format!(
            "SSRF blocked: IPv4 address {v4} is non-public"
        ))),
        Host::Ipv6(v6) if is_forbidden_ipv6(v6) => Err(CheckError::Config(format!(
            "SSRF blocked: IPv6 address {v6} is non-public"
        ))),
        Host::Domain(domain) if is_forbidden_hostname(domain) => Err(CheckError::Config(format!(
            "SSRF blocked: hostname `{domain}` is local or internal"
        ))),
        _ => Ok(()),
    }
}

struct SsrfSafeResolver;

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            if is_forbidden_hostname(&host) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("SSRF blocked: hostname `{host}` is local or internal"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Vec<SocketAddr> =
                tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host.as_str(), 0)))
                    .await
                    .map_err(|_| {
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("DNS lookup timed out for `{host}`"),
                        )) as Box<dyn std::error::Error + Send + Sync>
                    })?
                    .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?
                    .collect();

            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("DNS lookup returned no addresses for `{host}`"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            for addr in &addrs {
                if is_forbidden_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "SSRF blocked: `{host}` resolved to non-public IP {}",
                            addr.ip()
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }

            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn collect_headers(map: &HeaderMap) -> Vec<(String, String)> {
    map.iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|val| (k.as_str().to_owned(), val.to_owned()))
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct SafeHttpClient {
    client: Client,
    #[cfg(test)]
    allow_private_for_tests: bool,
}

impl SafeHttpClient {
    pub fn new(timeout: Duration) -> Result<Self, CheckError> {
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(timeout.min(CONNECT_TIMEOUT))
            .timeout(timeout)
            .redirect(Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(SsrfSafeResolver))
            .build()?;

        Ok(Self {
            client,
            #[cfg(test)]
            allow_private_for_tests: false,
        })
    }

    pub fn with_defaults() -> Result<Self, CheckError> {
        Self::new(REQUEST_TIMEOUT)
    }

    #[cfg(test)]
    pub(crate) fn for_local_tests() -> Self {
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .redirect(Policy::none())
            .no_proxy()
            .build()
            .expect("test reqwest client");
        Self {
            client,
            allow_private_for_tests: true,
        }
    }

    #[allow(clippy::unused_self)]
    fn validate_url(&self, url: &Url) -> Result<(), CheckError> {
        #[cfg(test)]
        if self.allow_private_for_tests
            && matches!(url.scheme(), "http" | "https")
            && matches!(url.host(), Some(Host::Ipv4(ip)) if ip.is_loopback())
        {
            return Ok(());
        }
        validate_public_url(url)
    }

    async fn send_once(&self, url: &Url) -> Result<reqwest::Response, CheckError> {
        self.validate_url(url)?;
        Ok(self.client.get(url.clone()).send().await?)
    }

    pub async fn fetch_page(&self, url: &Url) -> Result<SiteSnapshot, CheckError> {
        let start = Instant::now();
        let mut current = url.clone();
        let mut redirect_chain = Vec::new();

        for _ in 0..=MAX_REDIRECTS {
            let resp = self.send_once(&current).await?;
            let status = resp.status();

            if status.is_redirection()
                && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
            {
                let next = current.join(loc)?;
                self.validate_url(&next)?;
                redirect_chain.push(RedirectHop {
                    url: current.to_string(),
                    status: status.as_u16(),
                    location: next.to_string(),
                });
                current = next;
                continue;
            }

            let headers = collect_headers(resp.headers());
            let body = read_body_limited(resp, MAX_HTML_BODY_BYTES).await?;
            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

            return Ok(SiteSnapshot::new(
                url.clone(),
                current,
                status.as_u16(),
                redirect_chain,
                headers,
                body,
                elapsed_ms,
            ));
        }

        Err(CheckError::Other(format!(
            "exceeded {MAX_REDIRECTS} redirects while fetching `{url}`"
        )))
    }

    pub async fn fetch_text(&self, url: &Url, max_bytes: usize) -> Result<TextFetch, CheckError> {
        let mut current = url.clone();

        for _ in 0..=MAX_REDIRECTS {
            let resp = self.send_once(&current).await?;
            let status = resp.status();

            if status.is_redirection()
                && let Some(loc) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
            {
                let next = current.join(loc)?;
                self.validate_url(&next)?;
                current = next;
                continue;
            }

            let headers = collect_headers(resp.headers());
            let body = read_body_limited(resp, max_bytes).await?;
            return Ok(TextFetch {
                final_url: current,
                status: status.as_u16(),
                headers,
                body,
            });
        }

        Err(CheckError::Other(format!(
            "exceeded {MAX_REDIRECTS} redirects while fetching `{url}`"
        )))
    }

    /// Fetches a single URL without following redirects, bounded to `max_bytes`.
    pub async fn fetch_text_no_redirect(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<TextFetch, CheckError> {
        let resp = self.send_once(url).await?;
        let status = resp.status();
        let headers = collect_headers(resp.headers());
        let body = read_body_limited(resp, max_bytes).await?;
        Ok(TextFetch {
            final_url: url.clone(),
            status: status.as_u16(),
            headers,
            body,
        })
    }

    /// Probes `http://<host>/` without following redirects to check if HTTP upgrades to HTTPS.
    pub async fn check_http_redirects_to_https(&self, url: &Url) -> Option<bool> {
        let mut http_url = url.clone();
        if http_url.set_scheme("http").is_err() {
            return None;
        }
        let _ = http_url.set_port(None);
        let resp = self.send_once(&http_url).await.ok()?;
        if !resp.status().is_redirection() {
            return Some(false);
        }
        let location = resp.headers().get(LOCATION)?.to_str().ok()?;
        let target = http_url.join(location).ok()?;
        Some(target.scheme().eq_ignore_ascii_case("https"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecordType {
    A,
    AAAA,
    MX,
    TXT,
    NS,
    DS,
    CAA,
}

impl RecordType {
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::NS => 2,
            Self::MX => 15,
            Self::TXT => 16,
            Self::AAAA => 28,
            Self::DS => 43,
            Self::CAA => 257,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::NS => "NS",
            Self::MX => "MX",
            Self::TXT => "TXT",
            Self::AAAA => "AAAA",
            Self::DS => "DS",
            Self::CAA => "CAA",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: u16,
    #[serde(default)]
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResponse {
    #[serde(rename = "Status", default)]
    pub status: u32,
    #[serde(rename = "AD", default)]
    pub ad: bool,
    #[serde(rename = "Answer", default)]
    pub answers: Vec<DnsAnswer>,
}

impl DnsResponse {
    #[must_use]
    pub fn txt_records(&self) -> Vec<String> {
        self.answers
            .iter()
            .filter(|a| a.rtype == RecordType::TXT.code())
            .map(|a| unquote_txt_data(&a.data))
            .collect()
    }

    #[must_use]
    pub fn records_of(&self, rtype: RecordType) -> Vec<String> {
        self.answers
            .iter()
            .filter(|a| a.rtype == rtype.code())
            .map(|a| a.data.trim().to_owned())
            .collect()
    }
}

pub type DnsFuture<'a> = Pin<Box<dyn Future<Output = Result<DnsResponse, CheckError>> + Send + 'a>>;

pub trait DnsResolver: Send + Sync {
    fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a>;
}

#[derive(Debug, Clone)]
pub struct DohResolver {
    client: Client,
}

impl DohResolver {
    pub fn new(timeout: Duration) -> Result<Self, CheckError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/dns-json"));

        let client = Client::builder()
            .connect_timeout(timeout.min(CONNECT_TIMEOUT))
            .timeout(timeout)
            .redirect(Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(SsrfSafeResolver))
            .default_headers(headers)
            .user_agent(USER_AGENT)
            .build()?;

        Ok(Self { client })
    }

    pub fn with_defaults() -> Result<Self, CheckError> {
        Self::new(REQUEST_TIMEOUT)
    }

    async fn query_endpoint(
        &self,
        endpoint: &str,
        name: &str,
        record_type: RecordType,
    ) -> Result<DnsResponse, CheckError> {
        let url =
            Url::parse_with_params(endpoint, &[("name", name), ("type", record_type.as_str())])?;
        let resp = self.client.get(url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(CheckError::Other(format!(
                "DoH endpoint `{endpoint}` returned HTTP {}",
                status.as_u16()
            )));
        }
        let body = read_body_limited(resp, MAX_DOH_BODY_BYTES).await?;
        Ok(serde_json::from_str(&body)?)
    }
}

impl DnsResolver for DohResolver {
    fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a> {
        Box::pin(async move {
            match self
                .query_endpoint(CLOUDFLARE_DOH_ENDPOINT, name, record_type)
                .await
            {
                Ok(resp) => Ok(resp),
                Err(primary_err) => match self
                    .query_endpoint(GOOGLE_DOH_ENDPOINT, name, record_type)
                    .await
                {
                    Ok(resp) => Ok(resp),
                    Err(fallback_err) => Err(CheckError::Other(format!(
                        "DoH lookup failed on Cloudflare ({primary_err}) and Google ({fallback_err})"
                    ))),
                },
            }
        })
    }
}

#[must_use]
pub fn unquote_txt_data(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') {
        return trimmed.to_owned();
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if in_quotes {
            out.push(ch);
        }
    }

    out
}

#[derive(Debug, Default, Clone)]
pub struct MockDnsResolver {
    records: HashMap<(String, RecordType), DnsResponse>,
}

impl MockDnsResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: &str, record_type: RecordType, response: DnsResponse) {
        let key = (name.trim_end_matches('.').to_ascii_lowercase(), record_type);
        self.records.insert(key, response);
    }

    pub fn add_records(&mut self, name: &str, record_type: RecordType, values: &[&str], ad: bool) {
        let answers = values
            .iter()
            .map(|val| DnsAnswer {
                name: name.to_owned(),
                rtype: record_type.code(),
                ttl: 300,
                data: (*val).to_owned(),
            })
            .collect();
        self.insert(
            name,
            record_type,
            DnsResponse {
                status: 0,
                ad,
                answers,
            },
        );
    }

    pub fn add_txt(&mut self, name: &str, values: &[&str]) {
        let quoted: Vec<String> = values.iter().map(|v| format!("\"{v}\"")).collect();
        let refs: Vec<&str> = quoted.iter().map(String::as_str).collect();
        self.add_records(name, RecordType::TXT, &refs, false);
    }
}

impl DnsResolver for MockDnsResolver {
    fn query<'a>(&'a self, name: &'a str, record_type: RecordType) -> DnsFuture<'a> {
        Box::pin(async move {
            let key = (name.trim_end_matches('.').to_ascii_lowercase(), record_type);
            Ok(self.records.get(&key).cloned().unwrap_or_default())
        })
    }
}

fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Normalizes a domain argument (accepting bare domains or URLs) and rejects local/invalid hosts.
pub fn normalize_domain(raw: &str) -> Result<String, CheckError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CheckError::Config("domain must not be empty".to_owned()));
    }
    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed)?
    } else {
        let authority = trimmed.split('/').next().unwrap_or(trimmed);
        if authority.contains('@')
            || authority.contains('?')
            || authority.contains('#')
            || authority.ends_with(':')
        {
            return Err(CheckError::Config(format!(
                "invalid or non-public domain `{raw}`"
            )));
        }
        Url::parse(&format!("https://{trimmed}"))?
    };

    validate_public_url(&parsed)?;
    let Some(Host::Domain(domain)) = parsed.host() else {
        return Err(CheckError::Config(format!(
            "invalid or non-public domain `{raw}`"
        )));
    };

    let lower = domain.to_ascii_lowercase();
    let clean = lower.strip_suffix('.').unwrap_or(&lower).to_owned();
    if clean.is_empty()
        || !clean.contains('.')
        || clean.parse::<IpAddr>().is_ok()
        || !is_valid_dns_name(&clean)
        || is_forbidden_hostname(&clean)
    {
        return Err(CheckError::Config(format!(
            "invalid or non-public domain `{raw}`"
        )));
    }
    Ok(clean)
}

/// Fetches a small text resource at `origin + path`, returning `None` on non-2xx or fetch error.
pub async fn fetch_optional_text(
    client: &SafeHttpClient,
    origin: &Url,
    path: &str,
) -> Option<String> {
    let target = origin.join(path).ok()?;
    let fetched = client.fetch_text(&target, MAX_TEXT_BODY_BYTES).await.ok()?;
    (200..300).contains(&fetched.status).then_some(fetched.body)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use url::Url;

    use super::{
        MockDnsResolver, RecordType, SafeHttpClient, SiteSnapshot, is_forbidden_ip,
        normalize_domain, unquote_txt_data, validate_public_url,
    };

    #[test]
    fn ssrf_blocks_loopback_rfc1918_link_local_nat64_and_local_hosts() {
        let blocked = [
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.100.100.200/",
            "http://[::1]/",
            "http://[fd00:ec2::254]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::127.0.0.1]/",
            "http://[fe80::1]/",
            "http://localhost:8080/",
            "https://internal.local/",
            "https://metadata.google.internal/",
            "https://user:pass@example.com/",
            "file:///etc/passwd",
        ];
        for raw in blocked {
            let url = Url::parse(raw).expect("valid test url");
            assert!(
                validate_public_url(&url).is_err(),
                "expected SSRF block for {raw}"
            );
        }

        let public = Url::parse("https://example.com/path").expect("valid public url");
        assert!(validate_public_url(&public).is_ok());
        assert!(!is_forbidden_ip(IpAddr::V4(Ipv4Addr::new(
            93, 184, 216, 34
        ))));
        assert!(is_forbidden_ip(IpAddr::V6(Ipv6Addr::new(
            0x0064, 0xff9b, 0, 0, 0, 0, 0x7f00, 0x0001
        ))));
    }

    #[tokio::test]
    async fn safe_http_client_blocks_redirect_to_private_ip() {
        // Start a local server that redirects to a private IP, and test that
        // SafeHttpClient::fetch_page rejects private-IP redirects.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        // Production client blocks the loopback initial URL directly.
        let prod_client = SafeHttpClient::with_defaults().expect("client");
        let loopback_url = Url::parse(&format!("http://{addr}/")).expect("url");
        let err = prod_client
            .fetch_page(&loopback_url)
            .await
            .expect_err("loopback blocked");
        assert!(err.to_string().contains("SSRF blocked"));

        // Local-test client allows loopback origin but must still block redirect to link-local IP.
        let local_client = SafeHttpClient::for_local_tests();
        let redir_err = local_client
            .fetch_page(&loopback_url)
            .await
            .expect_err("redirect to metadata IP must be blocked");
        assert!(
            redir_err.to_string().contains("SSRF blocked"),
            "unexpected error: {redir_err}"
        );

        server.abort();
    }

    #[test]
    fn parses_html_once_via_scraper_helpers() {
        let url = Url::parse("https://example.com/").expect("url");
        let html = r#"<!doctype html><html lang="en"><head>
            <title>Test Page</title>
            <meta name="description" content="A crisp test page">
            <meta property="og:title" content="Test OG">
            <link rel="canonical" href="https://example.com/">
            <script type="application/ld+json">{"@type":"WebSite","name":"Test"}</script>
        </head><body>
            <main><h1>Hello World</h1><p>Visible words here.</p></main>
            <script>var ignored = "not visible words";</script>
            <style>body { color: red; }</style>
        </body></html>"#;

        let snap = SiteSnapshot::new(url.clone(), url, 200, vec![], vec![], html.to_owned(), 10);
        assert_eq!(snap.title().as_deref(), Some("Test Page"));
        assert_eq!(snap.html_lang().as_deref(), Some("en"));
        let meta = snap.meta_tags();
        assert_eq!(
            meta.get("description").map(String::as_str),
            Some("A crisp test page")
        );
        assert_eq!(meta.get("og:title").map(String::as_str), Some("Test OG"));
        assert_eq!(snap.canonicals(), vec!["https://example.com/"]);
        assert_eq!(snap.json_ld_blocks().len(), 1);
        assert!(snap.has_main_landmark());
        assert_eq!(snap.visible_word_count(), 5);
    }

    #[test]
    fn unquotes_split_txt_records_and_normalizes_domains() {
        assert_eq!(
            unquote_txt_data("\"v=spf1 \" \"include:example.test -all\""),
            "v=spf1 include:example.test -all"
        );
        assert_eq!(
            normalize_domain("https://Example.COM/page").expect("valid domain"),
            "example.com"
        );
        assert!(normalize_domain("localhost").is_err());
        assert!(normalize_domain("127.0.0.1").is_err());
        assert!(normalize_domain("[::1]").is_err());
    }

    #[tokio::test]
    async fn mock_dns_resolver_returns_inserted_txt_records() {
        let mut resolver = MockDnsResolver::new();
        resolver.add_txt("example.com", &["v=spf1 -all"]);
        let resp = super::DnsResolver::query(&resolver, "EXAMPLE.COM.", RecordType::TXT)
            .await
            .expect("mock query");
        assert_eq!(resp.txt_records(), vec!["v=spf1 -all"]);
    }
}
