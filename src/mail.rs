use crate::check::{CheckError, CheckReport, Finding};
use crate::snapshot::{DnsResolver, DohResolver, RecordType, normalize_domain};

const COMMON_DKIM_SELECTORS: &[&str] = &[
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "dkim",
    "mail",
    "fm1",
    "protonmail",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct MxRecord {
    priority: u16,
    exchange: String,
}

fn parse_mx_records(raw: &[String]) -> Vec<MxRecord> {
    let mut records: Vec<MxRecord> = raw
        .iter()
        .filter_map(|entry| {
            let mut parts = entry.split_whitespace();
            let priority = parts.next()?.parse::<u16>().ok()?;
            let exchange = parts.next()?.trim_end_matches('.').to_ascii_lowercase();
            Some(MxRecord { priority, exchange })
        })
        .collect();
    records.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.exchange.cmp(&b.exchange))
    });
    records
}

fn infer_mail_provider(mx: &[MxRecord]) -> Option<&'static str> {
    for record in mx {
        let host = record.exchange.as_str();
        if host.contains("google.com") || host.contains("googlemail.com") {
            return Some("Google Workspace");
        }
        if host.contains("protection.outlook.com") || host.contains("mail.eo.outlook.com") {
            return Some("Microsoft 365");
        }
        if host.contains("messagingengine.com") {
            return Some("Fastmail");
        }
        if host.contains("protonmail.ch") {
            return Some("Proton Mail");
        }
        if host.contains("mx.cloudflare.net") {
            return Some("Cloudflare Email Routing");
        }
        if host.contains("zoho.com") || host.contains("zoho.eu") {
            return Some("Zoho Mail");
        }
        if host.contains("pphosted.com") {
            return Some("Proofpoint");
        }
        if host.contains("mimecast.com") {
            return Some("Mimecast");
        }
    }
    None
}

fn count_spf_lookups(spf: &str) -> usize {
    spf.split_whitespace()
        .skip(1)
        .filter(|tok| {
            let clean = tok
                .trim_start_matches(['+', '-', '~', '?'])
                .to_ascii_lowercase();
            clean.starts_with("include:")
                || clean == "a"
                || clean.starts_with("a:")
                || clean.starts_with("a/")
                || clean == "mx"
                || clean.starts_with("mx:")
                || clean.starts_with("mx/")
                || clean == "ptr"
                || clean.starts_with("ptr:")
                || clean.starts_with("exists:")
                || clean.starts_with("redirect=")
        })
        .count()
}

fn evaluate_spf(txt_records: &[String]) -> Vec<Finding> {
    let spf_records: Vec<&String> = txt_records
        .iter()
        .filter(|r| {
            let lower = r.trim().to_ascii_lowercase();
            lower == "v=spf1" || lower.starts_with("v=spf1 ")
        })
        .collect();

    if spf_records.is_empty() {
        return vec![
            Finding::fail("SPF record", Some("no v=spf1 TXT record found".to_owned()))
                .with_rule("mail/spf"),
        ];
    }

    let mut findings = Vec::new();
    if spf_records.len() > 1 {
        findings.push(
            Finding::fail(
                "Multiple SPF records",
                Some(format!(
                    "found {} v=spf1 records (RFC 7208 allows at most one)",
                    spf_records.len()
                )),
            )
            .with_rule("mail/spf-multiple"),
        );
    }

    let spf = spf_records[0].trim();
    let lower = spf.to_ascii_lowercase();
    let lookups = count_spf_lookups(spf);
    if lookups > 10 {
        findings.push(
            Finding::fail(
                "SPF DNS lookup limit",
                Some(format!(
                    "{lookups} DNS-querying mechanisms exceed RFC 7208 limit of 10"
                )),
            )
            .with_rule("mail/spf-lookups"),
        );
    }

    let tokens: Vec<&str> = lower.split_whitespace().collect();
    if tokens.contains(&"+all") || tokens.contains(&"all") {
        findings.push(
            Finding::fail(
                "SPF policy",
                Some("uses permissive +all (allows any sender)".to_owned()),
            )
            .with_rule("mail/spf"),
        );
    } else if tokens.contains(&"-all") {
        findings.push(
            Finding::pass(
                "SPF policy",
                Some(format!("hard fail (-all), {lookups} lookup(s)")),
            )
            .with_rule("mail/spf"),
        );
    } else if tokens.contains(&"~all") {
        findings.push(
            Finding::warn(
                "SPF policy",
                Some(format!(
                    "soft fail (~all), {lookups} lookup(s); prefer -all"
                )),
            )
            .with_rule("mail/spf"),
        );
    } else if tokens.contains(&"?all") {
        findings.push(
            Finding::warn("SPF policy", Some("neutral policy (?all)".to_owned()))
                .with_rule("mail/spf"),
        );
    } else {
        findings.push(
            Finding::warn(
                "SPF policy",
                Some("missing terminal all mechanism".to_owned()),
            )
            .with_rule("mail/spf"),
        );
    }

    findings
}

fn parse_dmarc_tag(record: &str, key: &str) -> Option<String> {
    for part in record.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

fn evaluate_dmarc(txt_records: &[String]) -> Vec<Finding> {
    let dmarc_records: Vec<&String> = txt_records
        .iter()
        .filter(|r| r.trim().to_ascii_lowercase().starts_with("v=dmarc1"))
        .collect();

    if dmarc_records.is_empty() {
        return vec![
            Finding::fail(
                "DMARC record",
                Some("no v=DMARC1 TXT record at _dmarc".to_owned()),
            )
            .with_rule("mail/dmarc"),
        ];
    }

    let mut findings = Vec::new();
    let record = dmarc_records[0].trim();
    let policy = parse_dmarc_tag(record, "p").map(|v| v.to_ascii_lowercase());
    let rua = parse_dmarc_tag(record, "rua");

    match policy.as_deref() {
        Some("reject" | "quarantine") => findings.push(
            Finding::pass(
                "DMARC policy",
                Some(format!("p={}", policy.as_deref().unwrap_or(""))),
            )
            .with_rule("mail/dmarc"),
        ),
        Some("none") => findings.push(
            Finding::warn(
                "DMARC policy",
                Some("p=none monitors only; enforce quarantine or reject".to_owned()),
            )
            .with_rule("mail/dmarc"),
        ),
        other => findings.push(
            Finding::fail(
                "DMARC policy",
                Some(format!("invalid or missing p= tag ({other:?})")),
            )
            .with_rule("mail/dmarc"),
        ),
    }

    if rua.is_none() {
        findings.push(
            Finding::warn(
                "DMARC reporting",
                Some("missing rua= aggregate reporting address".to_owned()),
            )
            .with_rule("mail/dmarc-rua"),
        );
    }

    findings
}

/// Audits MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, and BIMI DNS records for `domain`.
#[allow(clippy::too_many_lines)]
pub async fn audit_mail_with_resolver(
    domain: &str,
    resolver: &dyn DnsResolver,
) -> Result<CheckReport, CheckError> {
    let clean = normalize_domain(domain)?;
    let dmarc_name = format!("_dmarc.{clean}");
    let mta_sts_name = format!("_mta-sts.{clean}");
    let tls_rpt_name = format!("_smtp._tls.{clean}");
    let bimi_name = format!("default._bimi.{clean}");

    let (mx_res, txt_res, dmarc_res, mta_res, tls_res, bimi_res) = tokio::join!(
        resolver.query(&clean, RecordType::MX),
        resolver.query(&clean, RecordType::TXT),
        resolver.query(&dmarc_name, RecordType::TXT),
        resolver.query(&mta_sts_name, RecordType::TXT),
        resolver.query(&tls_rpt_name, RecordType::TXT),
        resolver.query(&bimi_name, RecordType::TXT),
    );

    let mut findings = Vec::new();
    let mx = parse_mx_records(&mx_res.map_or_default(|r| r.records_of(RecordType::MX)));
    if mx.is_empty() {
        findings.push(
            Finding::warn("MX records", Some("no MX records found".to_owned()))
                .with_rule("mail/mx"),
        );
    } else {
        let provider = infer_mail_provider(&mx).map_or_default(|p| format!(" ({p})"));
        findings.push(
            Finding::pass(
                "MX records",
                Some(format!("{} record(s){provider}", mx.len())),
            )
            .with_rule("mail/mx")
            .with_items(
                mx.iter()
                    .map(|m| format!("{} {}", m.priority, m.exchange))
                    .collect(),
            ),
        );
    }

    let root_txt = txt_res.map_or_default(|r| r.txt_records());
    findings.extend(evaluate_spf(&root_txt));

    let dmarc_txt = dmarc_res.map_or_default(|r| r.txt_records());
    findings.extend(evaluate_dmarc(&dmarc_txt));

    let mut dkim_selectors = Vec::new();
    for selector in COMMON_DKIM_SELECTORS {
        let qname = format!("{selector}._domainkey.{clean}");
        if let Ok(resp) = resolver.query(&qname, RecordType::TXT).await
            && resp.txt_records().iter().any(|txt| {
                let lower = txt.to_ascii_lowercase();
                lower.contains("v=dkim1") || lower.contains("p=")
            })
        {
            dkim_selectors.push((*selector).to_owned());
        }
    }
    if dkim_selectors.is_empty() {
        findings.push(
            Finding::warn(
                "DKIM selectors",
                Some("no common DKIM selectors found".to_owned()),
            )
            .with_rule("mail/dkim"),
        );
    } else {
        findings.push(
            Finding::pass("DKIM selectors", Some(dkim_selectors.join(", "))).with_rule("mail/dkim"),
        );
    }

    let has_mta_sts = mta_res
        .map_or_default(|r| r.txt_records())
        .iter()
        .any(|t| t.to_ascii_lowercase().starts_with("v=stsv1"));
    if has_mta_sts {
        findings.push(
            Finding::pass("MTA-STS", Some("v=STSv1 TXT record present".to_owned()))
                .with_rule("mail/mta-sts"),
        );
    } else {
        findings.push(
            Finding::warn("MTA-STS", Some("no _mta-sts TXT record".to_owned()))
                .with_rule("mail/mta-sts"),
        );
    }

    let has_tls_rpt = tls_res
        .map_or_default(|r| r.txt_records())
        .iter()
        .any(|t| t.to_ascii_lowercase().starts_with("v=tlsrptv1"));
    if has_tls_rpt {
        findings.push(
            Finding::pass("TLS-RPT", Some("v=TLSRPTv1 TXT record present".to_owned()))
                .with_rule("mail/tls-rpt"),
        );
    } else {
        findings.push(
            Finding::warn("TLS-RPT", Some("no _smtp._tls TXT record".to_owned()))
                .with_rule("mail/tls-rpt"),
        );
    }

    let has_bimi = bimi_res
        .map_or_default(|r| r.txt_records())
        .iter()
        .any(|t| t.to_ascii_lowercase().starts_with("v=bimi1"));
    if has_bimi {
        findings.push(
            Finding::pass("BIMI", Some("v=BIMI1 TXT record present".to_owned()))
                .with_rule("mail/bimi"),
        );
    }

    Ok(CheckReport::new("mail", findings))
}

pub async fn run_mail(domain: &str) -> Result<CheckReport, CheckError> {
    let resolver = DohResolver::with_defaults()?;
    audit_mail_with_resolver(domain, &resolver).await
}
