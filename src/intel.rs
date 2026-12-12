use std::collections::BTreeSet;

use serde::Serialize;
use url::Url;

use crate::check::{CheckError, CheckReport, Finding, Severity, format_audit_findings_text};
use crate::checks::http::parse_html_attr;
use crate::snapshot::{
    DnsResolver, DohResolver, PageSnapshot, RecordType, SafeHttpClient, extract_open_tags,
};

#[derive(Debug, Clone, Default, Serialize)]
pub struct IntelDnsSummary {
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub ns_records: Vec<String>,
    pub dns_provider: Option<String>,
    pub caa_records: Vec<String>,
    pub dnssec_ad: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct IntelReport {
    pub url: String,
    pub host: String,
    pub server: Option<String>,
    pub cdn_or_host: Vec<String>,
    pub technologies: Vec<String>,
    pub third_party_domains: Vec<String>,
    pub dns: IntelDnsSummary,
    pub passed: bool,
    pub findings: Vec<Finding>,
}

impl IntelReport {
    #[must_use]
    pub fn to_check_report(&self) -> CheckReport {
        CheckReport::new("intel", self.findings.clone())
    }
}

fn infer_dns_provider(ns_records: &[String]) -> Option<String> {
    for ns in ns_records {
        let lower = ns.to_ascii_lowercase();
        if lower.contains("cloudflare.com") {
            return Some("Cloudflare DNS".to_owned());
        }
        if lower.contains("awsdns") {
            return Some("Amazon Route 53".to_owned());
        }
        if lower.contains("googledomains.com") || lower.contains("google.com") {
            return Some("Google Cloud DNS".to_owned());
        }
        if lower.contains("nsone.net") {
            return Some("NS1".to_owned());
        }
        if lower.contains("vercel-dns.com") {
            return Some("Vercel DNS".to_owned());
        }
        if lower.contains("domaincontrol.com") {
            return Some("GoDaddy DNS".to_owned());
        }
        if lower.contains("registrar-servers.com") {
            return Some("Namecheap DNS".to_owned());
        }
    }
    None
}

fn detect_cdn_and_hosting(snapshot: &PageSnapshot) -> Vec<String> {
    let mut detected = BTreeSet::new();
    let server = snapshot.header("server").unwrap_or("").to_ascii_lowercase();

    if snapshot.header("cf-ray").is_some() || server.contains("cloudflare") {
        detected.insert("Cloudflare".to_owned());
    }
    if snapshot.header("x-vercel-id").is_some() || server.contains("vercel") {
        detected.insert("Vercel".to_owned());
    }
    if snapshot.header("x-nf-request-id").is_some() || server.contains("netlify") {
        detected.insert("Netlify".to_owned());
    }
    if snapshot.header("x-amz-cf-id").is_some() || server.contains("cloudfront") {
        detected.insert("Amazon CloudFront".to_owned());
    }
    if snapshot.header("fly-request-id").is_some() || server.contains("fly") {
        detected.insert("Fly.io".to_owned());
    }
    if snapshot.header("x-github-request-id").is_some() || server.contains("github.com") {
        detected.insert("GitHub Pages".to_owned());
    }
    if snapshot
        .header("x-served-by")
        .is_some_and(|v| v.to_ascii_lowercase().contains("cache-"))
        || snapshot.header("fastly-restarts").is_some()
    {
        detected.insert("Fastly".to_owned());
    }
    if snapshot.header("x-shopify-stage").is_some() || snapshot.header("x-shopid").is_some() {
        detected.insert("Shopify".to_owned());
    }

    detected.into_iter().collect()
}

fn detect_technologies(snapshot: &PageSnapshot) -> Vec<String> {
    let mut tech = BTreeSet::new();
    let html = &snapshot.body;
    let lower = html.to_ascii_lowercase();

    if html.contains("__NEXT_DATA__") || html.contains("/_next/static/") {
        tech.insert("Next.js".to_owned());
    }
    if html.contains("__NUXT__") || html.contains("/_nuxt/") {
        tech.insert("Nuxt".to_owned());
    }
    if html.contains("astro-island") || lower.contains("content=\"astro") {
        tech.insert("Astro".to_owned());
    }
    if html.contains("data-sveltekit") || html.contains("__sveltekit") {
        tech.insert("SvelteKit".to_owned());
    }
    if html.contains("wp-content/") || html.contains("wp-includes/") {
        tech.insert("WordPress".to_owned());
    }
    if html.contains("cdn.shopify.com") || snapshot.header("x-shopify-stage").is_some() {
        tech.insert("Shopify".to_owned());
    }
    if html.contains("website-files.com") || lower.contains("content=\"webflow") {
        tech.insert("Webflow".to_owned());
    }
    if html.contains("squarespace.com") || html.contains("static1.squarespace") {
        tech.insert("Squarespace".to_owned());
    }
    if lower.contains("content=\"hugo") {
        tech.insert("Hugo".to_owned());
    }
    if lower.contains("content=\"ghost") {
        tech.insert("Ghost".to_owned());
    }
    if html.contains("data-reactroot") || html.contains("__REACT_DEVTOOLS") {
        tech.insert("React".to_owned());
    }
    if lower.contains("tailwindcss") || html.contains("tw-") {
        tech.insert("Tailwind CSS".to_owned());
    }
    if lower.contains("bootstrap.min.css") || lower.contains("bootstrap.bundle") {
        tech.insert("Bootstrap".to_owned());
    }

    if let Some(powered_by) = snapshot.header("x-powered-by") {
        let trimmed = powered_by.trim();
        if !trimmed.is_empty() {
            tech.insert(trimmed.to_owned());
        }
    }

    tech.into_iter().collect()
}

fn extract_third_party_domains(snapshot: &PageSnapshot) -> Vec<String> {
    let base_host = snapshot
        .host()
        .unwrap_or("")
        .strip_prefix("www.")
        .unwrap_or(snapshot.host().unwrap_or(""))
        .to_ascii_lowercase();
    let mut domains = BTreeSet::new();

    for tag in extract_open_tags(&snapshot.body, "script") {
        if let Some(src) = parse_html_attr(tag, "src")
            && let Ok(parsed) = snapshot.final_url.join(&src)
            && let Some(host) = parsed.host_str()
        {
            let lower = host.to_ascii_lowercase();
            let apex = lower.strip_prefix("www.").unwrap_or(&lower);
            if !base_host.is_empty()
                && apex != base_host
                && !apex.ends_with(&format!(".{base_host}"))
            {
                domains.insert(lower);
            }
        }
    }

    domains.into_iter().collect()
}

pub async fn query_intel_dns(host: &str, resolver: &dyn DnsResolver) -> IntelDnsSummary {
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    let (a_res, aaaa_res, ns_res, caa_res) = tokio::join!(
        resolver.query(&clean, RecordType::A),
        resolver.query(&clean, RecordType::AAAA),
        resolver.query(&clean, RecordType::NS),
        resolver.query(&clean, RecordType::CAA),
    );

    let (a_records, dnssec_ad) = match a_res {
        Ok(resp) => (resp.records_of(RecordType::A), resp.ad),
        Err(_) => (Vec::new(), false),
    };
    let aaaa_records = aaaa_res.map_or_default(|r| r.records_of(RecordType::AAAA));
    let ns_records: Vec<String> = ns_res.map_or_default(|r| {
        r.records_of(RecordType::NS)
            .into_iter()
            .map(|v| v.trim_end_matches('.').to_ascii_lowercase())
            .collect()
    });
    let caa_records = caa_res.map_or_default(|r| r.records_of(RecordType::CAA));
    let dns_provider = infer_dns_provider(&ns_records);

    IntelDnsSummary {
        a_records,
        aaaa_records,
        ns_records,
        dns_provider,
        caa_records,
        dnssec_ad,
    }
}

#[must_use]
pub fn analyze_intel(snapshot: &PageSnapshot, dns: IntelDnsSummary) -> IntelReport {
    let host = snapshot.host().unwrap_or("").to_owned();
    let server = snapshot.header("server").map(|s| s.trim().to_owned());
    let cdn_or_host = detect_cdn_and_hosting(snapshot);
    let technologies = detect_technologies(snapshot);
    let third_party_domains = extract_third_party_domains(snapshot);

    let mut findings = Vec::new();

    let infra_detail = match (cdn_or_host.is_empty(), &server) {
        (false, Some(s)) => format!("{} (server: {s})", cdn_or_host.join(", ")),
        (false, None) => cdn_or_host.join(", "),
        (true, Some(s)) => format!("server: {s}"),
        (true, None) => "no CDN or server fingerprint detected".to_owned(),
    };
    findings.push(Finding::pass("Hosting and edge", Some(infra_detail)).with_rule("intel/hosting"));

    let stack_detail = if technologies.is_empty() {
        "no framework signature detected".to_owned()
    } else {
        technologies.join(", ")
    };
    findings.push(Finding::pass("Tech stack", Some(stack_detail)).with_rule("intel/stack"));

    if dns.caa_records.is_empty() {
        findings.push(
            Finding::warn(
                "CAA records",
                Some("no CAA records restrict certificate issuance".to_owned()),
            )
            .with_rule("intel/caa"),
        );
    } else {
        findings.push(
            Finding::pass(
                "CAA records",
                Some(format!(
                    "{} CAA record(s) configured",
                    dns.caa_records.len()
                )),
            )
            .with_rule("intel/caa"),
        );
    }

    if dns.aaaa_records.is_empty() {
        findings.push(
            Finding::warn("IPv6 support", Some("no AAAA records found".to_owned()))
                .with_rule("intel/ipv6"),
        );
    } else {
        findings.push(
            Finding::pass(
                "IPv6 support",
                Some(format!("{} AAAA record(s)", dns.aaaa_records.len())),
            )
            .with_rule("intel/ipv6"),
        );
    }

    if !third_party_domains.is_empty() {
        findings.push(
            Finding::pass(
                "Third-party scripts",
                Some(format!(
                    "{} external script origin(s)",
                    third_party_domains.len()
                )),
            )
            .with_rule("intel/third-party")
            .with_items(third_party_domains.iter().take(8).cloned().collect()),
        );
    }

    let passed = !findings.iter().any(|f| f.severity == Severity::Fail);

    IntelReport {
        url: snapshot.final_url.to_string(),
        host,
        server,
        cdn_or_host,
        technologies,
        third_party_domains,
        dns,
        passed,
        findings,
    }
}

pub async fn run_intel(url: &Url) -> Result<IntelReport, CheckError> {
    let client = SafeHttpClient::default();
    let snapshot = client.fetch_page(url).await?;
    let resolver = DohResolver::with_defaults()?;
    let dns = match snapshot.host() {
        Some(host) => query_intel_dns(host, &resolver).await,
        None => IntelDnsSummary::default(),
    };
    Ok(analyze_intel(&snapshot, dns))
}

#[must_use]
pub fn format_intel_text(report: &IntelReport) -> String {
    format_audit_findings_text(&format!("sitecheck intel {}", report.url), &report.findings)
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{analyze_intel, query_intel_dns};
    use crate::snapshot::{MockDnsResolver, PageSnapshot, RecordType};

    #[tokio::test]
    async fn fingerprints_stack_cdn_third_party_and_dns() {
        let url = Url::parse("https://example.com/").expect("valid url");
        let snap = PageSnapshot {
            requested_url: url.clone(),
            final_url: url,
            status: 200,
            redirect_chain: Vec::new(),
            headers: vec![
                ("server".to_owned(), "cloudflare".to_owned()),
                ("cf-ray".to_owned(), "abc123-SJC".to_owned()),
            ],
            body: r#"<html><head><script src="https://cdn.example.net/analytics.js"></script></head><body><div id="__NEXT_DATA__">{}</div></body></html>"#.to_owned(),
            elapsed_ms: 15,
        };

        let mut resolver = MockDnsResolver::new();
        resolver.add_records("example.com", RecordType::A, &["93.184.216.34"], true);
        resolver.add_records(
            "example.com",
            RecordType::AAAA,
            &["2606:2800:220:1::"],
            true,
        );
        resolver.add_records(
            "example.com",
            RecordType::NS,
            &["ns1.cloudflare.com."],
            true,
        );
        resolver.add_records(
            "example.com",
            RecordType::CAA,
            &["0 issue \"letsencrypt.org\""],
            true,
        );

        let dns = query_intel_dns("example.com", &resolver).await;
        let report = analyze_intel(&snap, dns);

        assert!(report.passed);
        assert_eq!(report.cdn_or_host, vec!["Cloudflare"]);
        assert_eq!(report.technologies, vec!["Next.js"]);
        assert_eq!(report.third_party_domains, vec!["cdn.example.net"]);
        assert_eq!(report.dns.dns_provider.as_deref(), Some("Cloudflare DNS"));
        assert!(report.dns.dnssec_ad);
    }
}
