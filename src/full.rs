use std::fmt::Write as _;

use clearway::{AuditOptions, Impact, audit_html};
use serde::Serialize;
use url::Url;

use crate::agent::{AgentReport, analyze_agent};
use crate::assets::{AssetsReport, analyze_assets};
use crate::check::{CheckError, CheckReport, Finding, Severity, write_findings_text};
use crate::checks::http::extract_all_canonicals;
use crate::checks::seo::extract_title;
use crate::checks::structured_data::extract_meta_tags;
use crate::intel::{IntelDnsSummary, IntelReport, analyze_intel, query_intel_dns};
use crate::mail::{MailReport, audit_mail_with_resolver};
use crate::security::{SecurityReport, analyze_security, probe_exposed_paths};
use crate::snapshot::{
    DnsResolver, DohResolver, PageSnapshot, SafeHttpClient, fetch_optional_text,
};
use crate::theme::{ThemeReport, analyze_theme, fetch_same_origin_stylesheets};

#[derive(Debug, Clone, Serialize)]
pub struct FullSummaryCounts {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FullAuditReport {
    pub url: String,
    pub status: u16,
    pub elapsed_ms: u64,
    pub passed: bool,
    pub counts: FullSummaryCounts,
    pub core: CheckReport,
    pub security: SecurityReport,
    pub assets: AssetsReport,
    pub agent: AgentReport,
    pub intel: IntelReport,
    pub theme: ThemeReport,
    pub mail: Option<MailReport>,
}

fn evaluate_core_snapshot(snapshot: &PageSnapshot) -> CheckReport {
    let mut findings = Vec::new();

    if (200..300).contains(&snapshot.status) {
        findings.push(
            Finding::pass(
                "HTTP status",
                Some(format!(
                    "HTTP {} ({} ms)",
                    snapshot.status, snapshot.elapsed_ms
                )),
            )
            .with_rule("http/homepage-status"),
        );
    } else {
        findings.push(
            Finding::fail("HTTP status", Some(format!("HTTP {}", snapshot.status)))
                .with_rule("http/homepage-status"),
        );
    }

    match extract_title(&snapshot.body) {
        Some(title) => {
            findings.push(Finding::pass("Page title", Some(title)).with_rule("seo/title"));
        }
        None => findings.push(
            Finding::warn("Page title", Some("missing <title> element".to_owned()))
                .with_rule("seo/title"),
        ),
    }

    let meta = extract_meta_tags(&snapshot.body);
    if meta
        .get("description")
        .is_some_and(|v| !v.trim().is_empty())
    {
        findings.push(
            Finding::pass("Meta description", Some("present".to_owned()))
                .with_rule("seo/meta-description"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Meta description",
                Some("missing <meta name=\"description\">".to_owned()),
            )
            .with_rule("seo/meta-description"),
        );
    }

    if extract_all_canonicals(&snapshot.body).is_empty() {
        findings.push(
            Finding::warn(
                "Canonical link",
                Some("missing rel=\"canonical\"".to_owned()),
            )
            .with_rule("seo/canonical"),
        );
    } else {
        findings.push(
            Finding::pass("Canonical link", Some("present".to_owned())).with_rule("seo/canonical"),
        );
    }

    let a11y = audit_html(&snapshot.body, &AuditOptions::default());
    if a11y.violations.is_empty() {
        findings.push(
            Finding::pass(
                "WCAG accessibility",
                Some(format!(
                    "0 violations across {} rules",
                    a11y.summary.rules_run
                )),
            )
            .with_rule("a11y/wcag"),
        );
    } else {
        let mut critical_or_serious = 0usize;
        let mut items = Vec::new();
        for violation in &a11y.violations {
            if matches!(violation.impact, Impact::Critical | Impact::Serious) {
                critical_or_serious += 1;
            }
            if items.len() < 5 {
                items.push(format!("{}: {}", violation.rule_id, violation.help));
            }
        }
        let detail = format!("{} WCAG violation(s)", a11y.violations.len());
        let finding = if critical_or_serious > 0 {
            Finding::fail("WCAG accessibility", Some(detail))
        } else {
            Finding::warn("WCAG accessibility", Some(detail))
        };
        findings.push(finding.with_rule("a11y/wcag").with_items(items));
    }

    CheckReport::new("core", findings)
}

#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_full_report(
    snapshot: &PageSnapshot,
    http_redirect: Option<bool>,
    exposed_paths: Vec<crate::security::ExposedPath>,
    robots_txt: Option<&str>,
    llms_txt: Option<&str>,
    llms_full_txt: Option<&str>,
    external_css: &[(String, String)],
    intel_dns: IntelDnsSummary,
    mail: Option<MailReport>,
    strict: bool,
) -> FullAuditReport {
    let core = evaluate_core_snapshot(snapshot);
    let security = analyze_security(snapshot, http_redirect, exposed_paths);
    let assets = analyze_assets(snapshot);
    let agent = analyze_agent(snapshot, robots_txt, llms_txt, llms_full_txt);
    let intel = analyze_intel(snapshot, intel_dns);
    let theme = analyze_theme(snapshot, external_css);

    let mut pass = 0usize;
    let mut warn = 0usize;
    let mut fail = 0usize;

    let all_findings = core
        .findings
        .iter()
        .chain(security.findings.iter())
        .chain(assets.findings.iter())
        .chain(agent.findings.iter())
        .chain(intel.findings.iter())
        .chain(theme.findings.iter())
        .chain(mail.iter().flat_map(|m| m.findings.iter()));

    for finding in all_findings {
        match finding.severity {
            Severity::Pass => pass += 1,
            Severity::Warn => warn += 1,
            Severity::Fail => fail += 1,
        }
    }

    let passed = fail == 0 && (!strict || warn == 0);

    FullAuditReport {
        url: snapshot.final_url.to_string(),
        status: snapshot.status,
        elapsed_ms: snapshot.elapsed_ms,
        passed,
        counts: FullSummaryCounts { pass, warn, fail },
        core,
        security,
        assets,
        agent,
        intel,
        theme,
        mail,
    }
}

async fn audit_mail_for_host(host: &str, resolver: &dyn DnsResolver) -> Option<MailReport> {
    let lower = host.to_ascii_lowercase();
    let domain = lower.strip_prefix("www.").unwrap_or(&lower);
    audit_mail_with_resolver(domain, resolver).await.ok()
}

pub async fn run_full(
    url: &Url,
    strict: bool,
    check_exposed: bool,
) -> Result<FullAuditReport, CheckError> {
    let client = SafeHttpClient::default();
    let resolver = DohResolver::with_defaults()?;
    run_full_with_resolver(&client, &resolver, url, strict, check_exposed).await
}

pub async fn run_full_with_resolver(
    client: &SafeHttpClient,
    resolver: &dyn DnsResolver,
    url: &Url,
    strict: bool,
    check_exposed: bool,
) -> Result<FullAuditReport, CheckError> {
    let snapshot = client.fetch_page(url).await?;
    let origin = snapshot.origin_url();
    let host = snapshot.host().map(str::to_owned);

    let http_redirect_fut = client.check_http_redirects_to_https(&snapshot.final_url);
    let exposed_fut = async {
        if check_exposed {
            match &origin {
                Some(orig) => probe_exposed_paths(client, orig).await,
                None => Vec::new(),
            }
        } else {
            Vec::new()
        }
    };
    let robots_fut = async {
        match &origin {
            Some(orig) => fetch_optional_text(client, orig, "/robots.txt").await,
            None => None,
        }
    };
    let llms_fut = async {
        match &origin {
            Some(orig) => fetch_optional_text(client, orig, "/llms.txt").await,
            None => None,
        }
    };
    let llms_full_fut = async {
        match &origin {
            Some(orig) => fetch_optional_text(client, orig, "/llms-full.txt").await,
            None => None,
        }
    };
    let css_fut = fetch_same_origin_stylesheets(client, &snapshot);
    let intel_dns_fut = async {
        match &host {
            Some(h) => query_intel_dns(h, resolver).await,
            None => IntelDnsSummary::default(),
        }
    };
    let mail_fut = async {
        match &host {
            Some(h) => audit_mail_for_host(h, resolver).await,
            None => None,
        }
    };

    let (
        http_redirect,
        exposed_paths,
        robots_txt,
        llms_txt,
        llms_full_txt,
        external_css,
        intel_dns,
        mail,
    ) = tokio::join!(
        http_redirect_fut,
        exposed_fut,
        robots_fut,
        llms_fut,
        llms_full_fut,
        css_fut,
        intel_dns_fut,
        mail_fut,
    );

    Ok(build_full_report(
        &snapshot,
        http_redirect,
        exposed_paths,
        robots_txt.as_deref(),
        llms_txt.as_deref(),
        llms_full_txt.as_deref(),
        &external_css,
        intel_dns,
        mail,
        strict,
    ))
}

fn write_section(out: &mut String, name: &str, findings: &[Finding]) {
    let status = if findings.iter().any(|f| f.severity == Severity::Fail) {
        Severity::Fail
    } else if findings.iter().any(|f| f.severity == Severity::Warn) {
        Severity::Warn
    } else {
        Severity::Pass
    };
    let _ = writeln!(out, "\n[{}] {name}", status.tag());
    write_findings_text(out, findings);
}

#[must_use]
pub fn format_full_text(report: &FullAuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "sitecheck full {} (HTTP {}, {} ms)",
        report.url, report.status, report.elapsed_ms
    );

    write_section(&mut out, "core", &report.core.findings);
    write_section(&mut out, "security", &report.security.findings);
    write_section(&mut out, "assets", &report.assets.findings);
    write_section(&mut out, "agent", &report.agent.findings);
    write_section(&mut out, "intel", &report.intel.findings);
    write_section(&mut out, "theme", &report.theme.findings);
    if let Some(mail) = &report.mail {
        write_section(&mut out, "mail", &mail.findings);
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
    use url::Url;

    use super::{audit_mail_for_host, build_full_report, format_full_text};
    use crate::intel::IntelDnsSummary;
    use crate::mail::audit_mail_with_resolver;
    use crate::snapshot::{MockDnsResolver, PageSnapshot, RecordType};

    #[tokio::test]
    async fn builds_unified_full_report_from_single_snapshot() {
        let url = Url::parse("https://example.com/").expect("valid url");
        let html = r#"<!doctype html><html lang="en"><head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Example Site</title>
            <meta name="description" content="Example site description">
            <meta property="og:title" content="Example Site">
            <meta property="og:description" content="Example site description">
            <link rel="canonical" href="https://example.com/">
            <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Example"}</script>
            <style>:root { --ink: #111111; } body { font-family: "Inter", sans-serif; color: var(--ink); }</style>
        </head><body><main><h1>Example Site</h1><p>One two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty twenty-one twenty-two twenty-three twenty-four twenty-five twenty-six twenty-seven twenty-eight twenty-nine thirty thirty-one.</p></main></body></html>"#;

        let snapshot = PageSnapshot {
            requested_url: url.clone(),
            final_url: url,
            status: 200,
            redirect_chain: Vec::new(),
            headers: vec![
                (
                    "strict-transport-security".to_owned(),
                    "max-age=31536000; includeSubDomains".to_owned(),
                ),
                (
                    "content-security-policy".to_owned(),
                    "default-src 'self'; frame-ancestors 'none'".to_owned(),
                ),
                ("x-content-type-options".to_owned(), "nosniff".to_owned()),
                (
                    "referrer-policy".to_owned(),
                    "strict-origin-when-cross-origin".to_owned(),
                ),
                ("permissions-policy".to_owned(), "camera=()".to_owned()),
                (
                    "cross-origin-opener-policy".to_owned(),
                    "same-origin".to_owned(),
                ),
                ("server".to_owned(), "cloudflare".to_owned()),
            ],
            body: html.to_owned(),
            elapsed_ms: 25,
        };

        let mut dns = MockDnsResolver::new();
        dns.add_records(
            "example.com",
            RecordType::MX,
            &["10 mail.example.com."],
            true,
        );
        dns.add_txt("example.com", &["v=spf1 -all"]);
        dns.add_txt(
            "_dmarc.example.com",
            &["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        );
        dns.add_txt("default._domainkey.example.com", &["v=DKIM1; p=ABC"]);
        dns.add_txt("_mta-sts.example.com", &["v=STSv1; id=1"]);
        dns.add_txt(
            "_smtp._tls.example.com",
            &["v=TLSRPTv1; rua=mailto:tls@example.com"],
        );
        let mail = audit_mail_with_resolver("example.com", &dns)
            .await
            .expect("mail");

        let report = build_full_report(
            &snapshot,
            Some(true),
            Vec::new(),
            Some("User-agent: *\nAllow: /\n"),
            Some("# Example\n\n- [Home](https://example.com/)\n"),
            None,
            &[],
            IntelDnsSummary {
                a_records: vec!["93.184.216.34".to_owned()],
                aaaa_records: vec!["2606:2800:220:1::".to_owned()],
                ns_records: vec!["ns1.cloudflare.com".to_owned()],
                dns_provider: Some("Cloudflare DNS".to_owned()),
                caa_records: vec!["0 issue \"letsencrypt.org\"".to_owned()],
                dnssec_ad: true,
            },
            Some(mail),
            true,
        );

        assert!(report.passed);
        assert_eq!(report.counts.fail, 0);
        assert_eq!(report.counts.warn, 0);
        let text = format_full_text(&report);
        assert!(text.contains("sitecheck full https://example.com/"));
        assert!(text.contains("[PASS] mail"));
    }

    #[tokio::test]
    async fn full_mail_audit_strips_leading_www_prefix() {
        let mut dns = MockDnsResolver::new();
        dns.add_records(
            "example.com",
            RecordType::MX,
            &["10 mail.example.com."],
            true,
        );
        dns.add_txt("example.com", &["v=spf1 -all"]);
        dns.add_txt("_dmarc.example.com", &["v=DMARC1; p=reject"]);

        let mail = audit_mail_for_host("www.example.com", &dns)
            .await
            .expect("mail report for apex");
        assert_eq!(mail.domain, "example.com");
        assert_eq!(mail.mx.len(), 1);
        assert_eq!(mail.mx[0].exchange, "mail.example.com");
        assert!(mail.spf.is_some());
        assert!(mail.dmarc.is_some());
    }
}
