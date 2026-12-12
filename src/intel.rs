use std::collections::BTreeSet;
use std::sync::LazyLock;

use scraper::Selector;
use serde::Serialize;

use crate::check::{CheckReport, Finding};
use crate::snapshot::{DnsResolver, RecordType, SiteSnapshot, must_selector};

static SEL_SCRIPT_SRC: LazyLock<Selector> = LazyLock::new(|| must_selector("script[src]"));

#[derive(Debug, Clone, Default, Serialize)]
pub struct IntelDnsSummary {
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub ns_records: Vec<String>,
    pub dns_provider: Option<String>,
    pub caa_records: Vec<String>,
    pub dnssec_ad: bool,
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

fn detect_cdn_and_hosting(snapshot: &SiteSnapshot) -> Vec<String> {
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

fn detect_technologies(snapshot: &SiteSnapshot) -> Vec<String> {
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

fn extract_third_party_domains(snapshot: &SiteSnapshot) -> Vec<String> {
    let base_host = snapshot
        .host()
        .unwrap_or("")
        .strip_prefix("www.")
        .unwrap_or(snapshot.host().unwrap_or(""))
        .to_ascii_lowercase();
    let mut domains = BTreeSet::new();

    for el in snapshot.html.select(&SEL_SCRIPT_SRC) {
        if let Some(src) = el.value().attr("src")
            && let Ok(parsed) = snapshot.final_url.join(src)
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
pub fn analyze_intel(snapshot: &SiteSnapshot, dns: &IntelDnsSummary) -> CheckReport {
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

    if let Some(provider) = &dns.dns_provider {
        findings.push(
            Finding::pass("DNS provider", Some(provider.clone())).with_rule("intel/dns-provider"),
        );
    }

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

    CheckReport::new("intel", findings)
}
