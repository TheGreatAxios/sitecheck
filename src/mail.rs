use serde::Serialize;

use crate::check::{CheckError, CheckReport, Finding, Severity, format_audit_findings_text};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MxRecord {
    pub priority: u16,
    pub exchange: String,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize)]
pub struct MailReport {
    pub domain: String,
    pub mx: Vec<MxRecord>,
    pub provider: Option<String>,
    pub spf: Option<String>,
    pub dmarc: Option<String>,
    pub dkim_selectors: Vec<String>,
    pub mta_sts: bool,
    pub tls_rpt: bool,
    pub bimi: bool,
    pub passed: bool,
    pub findings: Vec<Finding>,
}

impl MailReport {
    #[must_use]
    pub fn to_check_report(&self) -> CheckReport {
        CheckReport::new("mail", self.findings.clone())
    }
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

fn infer_mail_provider(mx: &[MxRecord]) -> Option<String> {
    for record in mx {
        let host = record.exchange.as_str();
        if host.contains("google.com") || host.contains("googlemail.com") {
            return Some("Google Workspace".to_owned());
        }
        if host.contains("protection.outlook.com") || host.contains("mail.eo.outlook.com") {
            return Some("Microsoft 365".to_owned());
        }
        if host.contains("messagingengine.com") {
            return Some("Fastmail".to_owned());
        }
        if host.contains("protonmail.ch") {
            return Some("Proton Mail".to_owned());
        }
        if host.contains("mx.cloudflare.net") {
            return Some("Cloudflare Email Routing".to_owned());
        }
        if host.contains("zoho.com") || host.contains("zoho.eu") {
            return Some("Zoho Mail".to_owned());
        }
        if host.contains("pphosted.com") {
            return Some("Proofpoint".to_owned());
        }
        if host.contains("mimecast.com") {
            return Some("Mimecast".to_owned());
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

fn evaluate_spf(txt_records: &[String]) -> (Option<String>, Vec<Finding>) {
    let spf_records: Vec<&String> = txt_records
        .iter()
        .filter(|r| {
            let lower = r.trim().to_ascii_lowercase();
            lower == "v=spf1" || lower.starts_with("v=spf1 ")
        })
        .collect();

    if spf_records.is_empty() {
        return (
            None,
            vec![
                Finding::fail("SPF record", Some("no v=spf1 TXT record found".to_owned()))
                    .with_rule("mail/spf"),
            ],
        );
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

    let spf = spf_records[0].trim().to_owned();
    let lower = spf.to_ascii_lowercase();
    let lookups = count_spf_lookups(&spf);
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

    (Some(spf), findings)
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

fn evaluate_dmarc(txt_records: &[String]) -> (Option<String>, Vec<Finding>) {
    let dmarc_records: Vec<&String> = txt_records
        .iter()
        .filter(|r| r.trim().to_ascii_lowercase().starts_with("v=dmarc1"))
        .collect();

    if dmarc_records.is_empty() {
        return (
            None,
            vec![
                Finding::fail(
                    "DMARC record",
                    Some("no v=DMARC1 TXT record at _dmarc".to_owned()),
                )
                .with_rule("mail/dmarc"),
            ],
        );
    }

    let mut findings = Vec::new();
    let record = dmarc_records[0].trim().to_owned();
    let policy = parse_dmarc_tag(&record, "p").map(|v| v.to_ascii_lowercase());
    let rua = parse_dmarc_tag(&record, "rua");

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

    (Some(record), findings)
}

async fn probe_dkim_and_transport(
    clean_domain: &str,
    resolver: &dyn DnsResolver,
    findings: &mut Vec<Finding>,
) -> (Vec<String>, bool, bool, bool) {
    let mut dkim_selectors = Vec::new();
    for selector in COMMON_DKIM_SELECTORS {
        let qname = format!("{selector}._domainkey.{clean_domain}");
        if let Ok(resp) = resolver.query(&qname, RecordType::TXT).await {
            let has_dkim = resp.txt_records().iter().any(|txt| {
                let lower = txt.to_ascii_lowercase();
                lower.contains("v=dkim1") || lower.contains("p=")
            });
            if has_dkim {
                dkim_selectors.push((*selector).to_owned());
            }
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
            Finding::pass(
                "DKIM selectors",
                Some(format!("found: {}", dkim_selectors.join(", "))),
            )
            .with_rule("mail/dkim"),
        );
    }

    let mta_sts = resolver
        .query(&format!("_mta-sts.{clean_domain}"), RecordType::TXT)
        .await
        .is_ok_and(|r| {
            r.txt_records()
                .iter()
                .any(|t| t.to_ascii_lowercase().starts_with("v=stsv1"))
        });
    findings.push(if mta_sts {
        Finding::pass("MTA-STS", Some("v=STSv1 TXT record present".to_owned()))
            .with_rule("mail/mta-sts")
    } else {
        Finding::warn("MTA-STS", Some("no _mta-sts TXT record".to_owned()))
            .with_rule("mail/mta-sts")
    });

    let tls_rpt = resolver
        .query(&format!("_smtp._tls.{clean_domain}"), RecordType::TXT)
        .await
        .is_ok_and(|r| {
            r.txt_records()
                .iter()
                .any(|t| t.to_ascii_lowercase().starts_with("v=tlsrptv1"))
        });
    findings.push(if tls_rpt {
        Finding::pass("TLS-RPT", Some("v=TLSRPTv1 TXT record present".to_owned()))
            .with_rule("mail/tls-rpt")
    } else {
        Finding::warn("TLS-RPT", Some("no _smtp._tls TXT record".to_owned()))
            .with_rule("mail/tls-rpt")
    });

    let bimi = resolver
        .query(&format!("default._bimi.{clean_domain}"), RecordType::TXT)
        .await
        .is_ok_and(|r| {
            r.txt_records()
                .iter()
                .any(|t| t.to_ascii_lowercase().starts_with("v=bimi1"))
        });
    if bimi {
        findings.push(
            Finding::pass("BIMI", Some("v=BIMI1 TXT record present".to_owned()))
                .with_rule("mail/bimi"),
        );
    }

    (dkim_selectors, mta_sts, tls_rpt, bimi)
}

pub async fn audit_mail_with_resolver(
    domain: &str,
    resolver: &dyn DnsResolver,
) -> Result<MailReport, CheckError> {
    let clean_domain = normalize_domain(domain)?;
    let mut findings = Vec::new();

    let mx_resp = resolver.query(&clean_domain, RecordType::MX).await?;
    let mx = parse_mx_records(&mx_resp.records_of(RecordType::MX));
    let provider = infer_mail_provider(&mx);

    if mx.is_empty() {
        findings.push(
            Finding::warn("MX records", Some("no MX records found".to_owned()))
                .with_rule("mail/mx"),
        );
    } else if mx.len() == 1 && mx[0].exchange.is_empty() {
        findings.push(
            Finding::pass(
                "MX records",
                Some("null MX (RFC 7505) indicates domain does not accept mail".to_owned()),
            )
            .with_rule("mail/mx"),
        );
    } else {
        let detail = match &provider {
            Some(p) => format!("{} record(s) ({p})", mx.len()),
            None => format!("{} record(s)", mx.len()),
        };
        findings.push(Finding::pass("MX records", Some(detail)).with_rule("mail/mx"));
    }

    let apex_txt = resolver.query(&clean_domain, RecordType::TXT).await?;
    let (spf, spf_findings) = evaluate_spf(&apex_txt.txt_records());
    findings.extend(spf_findings);

    let dmarc_name = format!("_dmarc.{clean_domain}");
    let dmarc_txt = resolver.query(&dmarc_name, RecordType::TXT).await?;
    let (dmarc, dmarc_findings) = evaluate_dmarc(&dmarc_txt.txt_records());
    findings.extend(dmarc_findings);

    let (dkim_selectors, mta_sts, tls_rpt, bimi) =
        probe_dkim_and_transport(&clean_domain, resolver, &mut findings).await;

    let passed = !findings.iter().any(|f| f.severity == Severity::Fail);

    Ok(MailReport {
        domain: clean_domain,
        mx,
        provider,
        spf,
        dmarc,
        dkim_selectors,
        mta_sts,
        tls_rpt,
        bimi,
        passed,
        findings,
    })
}

pub async fn run_mail(domain: &str) -> Result<MailReport, CheckError> {
    let resolver = DohResolver::with_defaults()?;
    audit_mail_with_resolver(domain, &resolver).await
}

#[must_use]
pub fn format_mail_text(report: &MailReport) -> String {
    format_audit_findings_text(
        &format!("sitecheck mail {}", report.domain),
        &report.findings,
    )
}

#[cfg(test)]
mod tests {
    use super::audit_mail_with_resolver;
    use crate::check::Severity;
    use crate::snapshot::{MockDnsResolver, RecordType};

    #[tokio::test]
    async fn passes_complete_mail_authentication_stack() {
        let mut dns = MockDnsResolver::new();
        dns.add_records(
            "example.com",
            RecordType::MX,
            &["10 aspmx.l.google.com.", "20 alt1.aspmx.l.google.com."],
            true,
        );
        dns.add_txt("example.com", &["v=spf1 include:_spf.google.com -all"]);
        dns.add_txt(
            "_dmarc.example.com",
            &["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        );
        dns.add_txt(
            "google._domainkey.example.com",
            &["v=DKIM1; k=rsa; p=MIIBIjAN"],
        );
        dns.add_txt("_mta-sts.example.com", &["v=STSv1; id=20260101"]);
        dns.add_txt(
            "_smtp._tls.example.com",
            &["v=TLSRPTv1; rua=mailto:tls@example.com"],
        );
        dns.add_txt(
            "default._bimi.example.com",
            &["v=BIMI1; l=https://example.com/logo.svg"],
        );

        let report = audit_mail_with_resolver("example.com", &dns)
            .await
            .expect("mail audit");
        assert!(report.passed);
        assert_eq!(report.provider.as_deref(), Some("Google Workspace"));
        assert_eq!(report.dkim_selectors, vec!["google"]);
        assert!(report.mta_sts);
        assert!(report.tls_rpt);
        assert!(report.bimi);
    }

    #[tokio::test]
    async fn fails_missing_spf_and_dmarc_or_permissive_spf() {
        let mut dns = MockDnsResolver::new();
        dns.add_txt("example.test", &["v=spf1 +all"]);
        let report = audit_mail_with_resolver("example.test", &dns)
            .await
            .expect("mail audit");
        assert!(!report.passed);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("mail/spf") && f.severity == Severity::Fail)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("mail/dmarc") && f.severity == Severity::Fail)
        );
    }
}
