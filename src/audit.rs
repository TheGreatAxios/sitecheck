use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;
use url::Url;

use crate::agent::analyze_agent;
use crate::assets::analyze_assets;
use crate::check::{CheckError, CheckReport, Severity, write_findings_text};
use crate::config::{RuleLevel, apply_rule_overrides};
use crate::intel::{IntelDnsSummary, analyze_intel, query_intel_dns};
use crate::mail::audit_mail_with_resolver;
use crate::security::{analyze_security, probe_exposed_paths};
use crate::snapshot::{DnsResolver, DohResolver, SafeHttpClient, fetch_optional_text};
use crate::theme::{analyze_theme, fetch_same_origin_stylesheets};
use crate::web::{analyze_a11y, analyze_http, analyze_seo};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditSection {
    Http,
    Seo,
    A11y,
    Security,
    Assets,
    Agent,
    Intel,
    Theme,
    Mail,
}

impl AuditSection {
    pub const ALL: &[Self] = &[
        Self::Http,
        Self::Seo,
        Self::A11y,
        Self::Security,
        Self::Assets,
        Self::Agent,
        Self::Intel,
        Self::Theme,
        Self::Mail,
    ];

    pub fn parse_name(raw: &str) -> Result<Self, CheckError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "seo" => Ok(Self::Seo),
            "a11y" => Ok(Self::A11y),
            "security" => Ok(Self::Security),
            "assets" => Ok(Self::Assets),
            "agent" => Ok(Self::Agent),
            "intel" => Ok(Self::Intel),
            "theme" => Ok(Self::Theme),
            "mail" => Ok(Self::Mail),
            other => Err(CheckError::Config(format!(
                "unknown audit section `{other}` (expected one of: http, seo, a11y, security, assets, agent, intel, theme, mail)"
            ))),
        }
    }

    pub fn parse_list(names: &[String]) -> Result<Vec<Self>, CheckError> {
        if names.is_empty() {
            return Ok(Self::ALL.to_vec());
        }
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let section = Self::parse_name(name)?;
            if !out.contains(&section) {
                out.push(section);
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    pub only: Vec<AuditSection>,
    pub strict: bool,
    pub check_exposed: bool,
    pub extra_paths: Vec<String>,
    pub rules: BTreeMap<String, RuleLevel>,
}

impl AuditOptions {
    fn enabled(&self, section: AuditSection) -> bool {
        self.only.is_empty() || self.only.contains(&section)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AuditCounts {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub url: String,
    pub status: u16,
    pub elapsed_ms: u64,
    pub passed: bool,
    pub counts: AuditCounts,
    pub sections: Vec<CheckReport>,
}

impl AuditReport {
    #[must_use]
    pub fn from_sections(
        url: String,
        status: u16,
        elapsed_ms: u64,
        mut sections: Vec<CheckReport>,
        rules: &BTreeMap<String, RuleLevel>,
        strict: bool,
    ) -> Self {
        let mut pass = 0usize;
        let mut warn = 0usize;
        let mut fail = 0usize;

        for section in &mut sections {
            apply_rule_overrides(&mut section.findings, rules);
            for finding in &section.findings {
                match finding.severity {
                    Severity::Pass => pass += 1,
                    Severity::Warn => warn += 1,
                    Severity::Fail => fail += 1,
                }
            }
        }

        let passed = fail == 0 && (!strict || warn == 0);
        Self {
            url,
            status,
            elapsed_ms,
            passed,
            counts: AuditCounts { pass, warn, fail },
            sections,
        }
    }
}

async fn audit_mail_for_host(host: &str, resolver: &dyn DnsResolver) -> Option<CheckReport> {
    let lower = host.to_ascii_lowercase();
    let domain = lower.strip_prefix("www.").unwrap_or(&lower);
    audit_mail_with_resolver(domain, resolver).await.ok()
}

/// Fetches `url` once and runs all enabled web audit sections.
pub async fn run_audit(url: &Url, opts: &AuditOptions) -> Result<AuditReport, CheckError> {
    let client = SafeHttpClient::with_defaults()?;
    let resolver = DohResolver::with_defaults()?;
    run_audit_with(&client, &resolver, url, opts).await
}

#[allow(clippy::too_many_lines)]
pub async fn run_audit_with(
    client: &SafeHttpClient,
    resolver: &dyn DnsResolver,
    url: &Url,
    opts: &AuditOptions,
) -> Result<AuditReport, CheckError> {
    let snapshot = client.fetch_page(url).await?;
    let origin = snapshot.origin_url();
    let host = snapshot.host().map(str::to_owned);

    let need_robots = opts.enabled(AuditSection::Http) || opts.enabled(AuditSection::Agent);
    let need_sitemap = opts.enabled(AuditSection::Http);
    let need_security = opts.enabled(AuditSection::Security);
    let need_agent = opts.enabled(AuditSection::Agent);
    let need_theme = opts.enabled(AuditSection::Theme);
    let need_intel = opts.enabled(AuditSection::Intel);
    let need_mail = opts.enabled(AuditSection::Mail);

    let http_redirect_fut = async {
        if need_security && snapshot.is_https() {
            client
                .check_http_redirects_to_https(&snapshot.final_url)
                .await
        } else {
            None
        }
    };
    let security_txt_fut = async {
        if need_security {
            match &origin {
                Some(orig) => fetch_optional_text(client, orig, "/.well-known/security.txt").await,
                None => None,
            }
        } else {
            None
        }
    };
    let exposed_fut = async {
        if need_security && opts.check_exposed {
            match &origin {
                Some(orig) => probe_exposed_paths(client, orig, &opts.extra_paths).await,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        }
    };
    let robots_fut = async {
        if need_robots {
            match &origin {
                Some(orig) => fetch_optional_text(client, orig, "/robots.txt").await,
                None => None,
            }
        } else {
            None
        }
    };
    let sitemap_fut = async {
        if need_sitemap {
            match &origin {
                Some(orig) => fetch_optional_text(client, orig, "/sitemap.xml").await,
                None => None,
            }
        } else {
            None
        }
    };
    let llms_fut = async {
        if need_agent {
            match &origin {
                Some(orig) => fetch_optional_text(client, orig, "/llms.txt").await,
                None => None,
            }
        } else {
            None
        }
    };
    let llms_full_fut = async {
        if need_agent {
            match &origin {
                Some(orig) => fetch_optional_text(client, orig, "/llms-full.txt").await,
                None => None,
            }
        } else {
            None
        }
    };
    let css_fut = async {
        if need_theme {
            fetch_same_origin_stylesheets(client, &snapshot).await
        } else {
            Vec::new()
        }
    };
    let intel_dns_fut = async {
        if need_intel {
            match &host {
                Some(h) => query_intel_dns(h, resolver).await,
                None => IntelDnsSummary::default(),
            }
        } else {
            IntelDnsSummary::default()
        }
    };
    let mail_fut = async {
        if need_mail {
            match &host {
                Some(h) => audit_mail_for_host(h, resolver).await,
                None => None,
            }
        } else {
            None
        }
    };

    let (
        http_redirect,
        security_txt,
        exposed_paths,
        robots_txt,
        sitemap_xml,
        llms_txt,
        llms_full_txt,
        external_css,
        intel_dns,
        mail,
    ) = tokio::join!(
        http_redirect_fut,
        security_txt_fut,
        exposed_fut,
        robots_fut,
        sitemap_fut,
        llms_fut,
        llms_full_fut,
        css_fut,
        intel_dns_fut,
        mail_fut,
    );

    let mut sections = Vec::new();
    if opts.enabled(AuditSection::Http) {
        sections.push(analyze_http(
            &snapshot,
            robots_txt.as_deref(),
            sitemap_xml.as_deref(),
        ));
    }
    if opts.enabled(AuditSection::Seo) {
        sections.push(analyze_seo(&snapshot));
    }
    if opts.enabled(AuditSection::A11y) {
        sections.push(analyze_a11y(&snapshot));
    }
    if opts.enabled(AuditSection::Security) {
        sections.push(analyze_security(
            &snapshot,
            http_redirect,
            security_txt.as_deref(),
            &exposed_paths,
        ));
    }
    if opts.enabled(AuditSection::Assets) {
        sections.push(analyze_assets(&snapshot));
    }
    if opts.enabled(AuditSection::Agent) {
        sections.push(analyze_agent(
            &snapshot,
            robots_txt.as_deref(),
            llms_txt.as_deref(),
            llms_full_txt.as_deref(),
        ));
    }
    if opts.enabled(AuditSection::Intel) {
        sections.push(analyze_intel(&snapshot, &intel_dns));
    }
    if opts.enabled(AuditSection::Theme) {
        sections.push(analyze_theme(&snapshot, &external_css));
    }
    if let Some(mail_report) = mail {
        sections.push(mail_report);
    }

    Ok(AuditReport::from_sections(
        snapshot.final_url.to_string(),
        snapshot.status,
        snapshot.elapsed_ms,
        sections,
        &opts.rules,
        opts.strict,
    ))
}

/// Runs a bare-domain DNS email audit without fetching HTTP.
pub async fn run_mail_audit(
    domain: &str,
    rules: &BTreeMap<String, RuleLevel>,
    strict: bool,
) -> Result<AuditReport, CheckError> {
    let resolver = DohResolver::with_defaults()?;
    let report = audit_mail_with_resolver(domain, &resolver).await?;
    Ok(AuditReport::from_sections(
        domain.to_owned(),
        0,
        0,
        vec![report],
        rules,
        strict,
    ))
}

#[must_use]
pub fn format_audit_text(report: &AuditReport) -> String {
    let mut out = String::new();
    if report.status > 0 {
        let _ = writeln!(
            out,
            "sitecheck {} (HTTP {}, {} ms)",
            report.url, report.status, report.elapsed_ms
        );
    } else {
        let _ = writeln!(out, "sitecheck mail {}", report.url);
    }

    for section in &report.sections {
        let _ = writeln!(out, "\n[{}] {}", section.status().tag(), section.name);
        write_findings_text(&mut out, &section.findings);
    }

    let overall = if report.passed { "PASSED" } else { "FAILED" };
    let _ = writeln!(
        out,
        "\nResult: {overall} ({} pass, {} warn, {} fail)",
        report.counts.pass, report.counts.warn, report.counts.fail
    );
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use url::Url;

    use super::{AuditOptions, AuditSection, format_audit_text, run_audit_with};
    use crate::check::Severity;
    use crate::config::RuleLevel;
    use crate::snapshot::{MockDnsResolver, SafeHttpClient};

    #[tokio::test]
    async fn fetches_homepage_exactly_once_across_all_web_passes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let root_hits = Arc::new(AtomicUsize::new(0));
        let root_hits_srv = Arc::clone(&root_hits);

        let html = r#"<!doctype html><html lang="en"><head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Single Fetch Proof</title>
            <meta name="description" content="Verifies homepage is fetched once.">
            <meta property="og:title" content="Single Fetch Proof">
            <meta property="og:description" content="Verifies homepage is fetched once.">
            <meta name="twitter:card" content="summary">
            <link rel="icon" href="/favicon.ico">
            <link rel="canonical" href="https://example.com/">
            <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Proof"}</script>
            <style>:root { --ink: #111; } body { color: var(--ink); }</style>
        </head><body><main><h1>Single Fetch Proof</h1><p>One two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty twenty-one twenty-two twenty-three twenty-four twenty-five twenty-six twenty-seven twenty-eight twenty-nine thirty thirty-one.</p></main></body></html>"#;

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&root_hits_srv);
                let body_html = html.to_owned();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");

                    let (status, ctype, body) = match path {
                        "/" => {
                            hits.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", "text/html; charset=utf-8", body_html)
                        }
                        "/robots.txt" => (
                            "200 OK",
                            "text/plain",
                            "User-agent: *\nAllow: /\n".to_owned(),
                        ),
                        "/sitemap.xml" => (
                            "200 OK",
                            "application/xml",
                            "<urlset><url><loc>https://example.com/</loc></url></urlset>"
                                .to_owned(),
                        ),
                        "/llms.txt" => (
                            "200 OK",
                            "text/markdown",
                            "# Proof\n\n- [Home](https://example.com/)\n".to_owned(),
                        ),
                        _ => ("404 Not Found", "text/plain", "not found".to_owned()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let client = SafeHttpClient::for_local_tests();
        let dns = MockDnsResolver::new();
        let url = Url::parse(&format!("http://{addr}/")).expect("url");
        let opts = AuditOptions {
            only: vec![
                AuditSection::Http,
                AuditSection::Seo,
                AuditSection::A11y,
                AuditSection::Security,
                AuditSection::Assets,
                AuditSection::Agent,
                AuditSection::Intel,
                AuditSection::Theme,
            ],
            strict: false,
            check_exposed: false,
            extra_paths: Vec::new(),
            rules: BTreeMap::new(),
        };

        let report = run_audit_with(&client, &dns, &url, &opts)
            .await
            .expect("audit succeeded");
        server.abort();

        assert_eq!(
            root_hits.load(Ordering::SeqCst),
            1,
            "GET / must be hit exactly once across all enabled web passes"
        );
        assert_eq!(report.sections.len(), 8);
        let text = format_audit_text(&report);
        assert!(text.contains("[PASS] http"));
        assert!(text.contains("[PASS] seo"));
        assert!(text.contains("[PASS] a11y"));
    }

    #[tokio::test]
    async fn rules_overrides_apply_uniformly_across_sections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let body = "<html><body><p>hi</p></body></html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut rules = BTreeMap::new();
        // Downgrade security/https failure to warn, disable agent/llms-txt, upgrade seo/title warn to error.
        rules.insert("security/https".to_owned(), RuleLevel::Warn);
        rules.insert("agent/llms-txt".to_owned(), RuleLevel::Off);
        rules.insert("seo/title".to_owned(), RuleLevel::Error);

        let client = SafeHttpClient::for_local_tests();
        let dns = MockDnsResolver::new();
        let url = Url::parse(&format!("http://{addr}/")).expect("url");
        let opts = AuditOptions {
            only: vec![
                AuditSection::Seo,
                AuditSection::Security,
                AuditSection::Agent,
            ],
            strict: false,
            check_exposed: false,
            extra_paths: Vec::new(),
            rules,
        };

        let report = run_audit_with(&client, &dns, &url, &opts)
            .await
            .expect("audit succeeded");
        server.abort();

        let seo = report
            .sections
            .iter()
            .find(|s| s.name == "seo")
            .expect("seo section");
        let title = seo
            .findings
            .iter()
            .find(|f| f.rule.as_deref() == Some("seo/title"))
            .expect("seo/title finding");
        assert_eq!(title.severity, Severity::Fail);

        let sec = report
            .sections
            .iter()
            .find(|s| s.name == "security")
            .expect("security section");
        let https = sec
            .findings
            .iter()
            .find(|f| f.rule.as_deref() == Some("security/https"))
            .expect("security/https finding");
        assert_eq!(https.severity, Severity::Warn);

        let agent = report
            .sections
            .iter()
            .find(|s| s.name == "agent")
            .expect("agent section");
        assert!(
            agent
                .findings
                .iter()
                .all(|f| f.rule.as_deref() != Some("agent/llms-txt"))
        );
    }
}
