use serde::Serialize;
use url::Url;

use crate::check::{CheckReport, Finding};
use crate::snapshot::{SafeHttpClient, SiteSnapshot, TextFetch};

const SENSITIVE_PATHS: &[(&str, &str)] = &[
    ("/.env", ""),
    ("/.git/HEAD", "ref: refs/"),
    ("/wp-config.php.bak", "DB_"),
    ("/phpinfo.php", "phpinfo()"),
    ("/server-status", "Apache Server Status"),
];
const MAX_PROBE_BYTES: usize = 32 * 1024;
const MIN_HSTS_MAX_AGE: u64 = 15_552_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExposedPath {
    pub path: String,
    pub status: u16,
}

fn parse_hsts_max_age(value: &str) -> Option<u64> {
    for part in value.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case("max-age")
        {
            return v.trim().trim_matches('"').parse::<u64>().ok();
        }
    }
    None
}

fn evaluate_hsts(snapshot: &SiteSnapshot) -> Finding {
    let Some(val) = snapshot.header("strict-transport-security") else {
        return Finding::warn(
            "Strict-Transport-Security",
            Some("missing HSTS header".to_owned()),
        )
        .with_rule("security/hsts");
    };
    let lower = val.to_ascii_lowercase();
    let max_age = parse_hsts_max_age(val).unwrap_or(0);
    if max_age < MIN_HSTS_MAX_AGE {
        return Finding::warn(
            "Strict-Transport-Security",
            Some(format!("max-age={max_age} is below 180 days ({val})")),
        )
        .with_rule("security/hsts");
    }
    if !lower.contains("includesubdomains") {
        return Finding::pass(
            "Strict-Transport-Security",
            Some(format!(
                "max-age={max_age} (consider adding includeSubDomains)"
            )),
        )
        .with_rule("security/hsts");
    }
    Finding::pass("Strict-Transport-Security", Some(val.trim().to_owned()))
        .with_rule("security/hsts")
}

fn evaluate_csp(snapshot: &SiteSnapshot) -> (Finding, bool) {
    let Some(val) = snapshot.header("content-security-policy") else {
        return (
            Finding::warn(
                "Content-Security-Policy",
                Some("missing CSP header".to_owned()),
            )
            .with_rule("security/csp"),
            false,
        );
    };
    let lower = val.to_ascii_lowercase();
    let has_frame_ancestors = lower.contains("frame-ancestors");
    let mut weak = Vec::new();
    if lower.contains("'unsafe-inline'") {
        weak.push("'unsafe-inline'");
    }
    if lower.contains("'unsafe-eval'") {
        weak.push("'unsafe-eval'");
    }
    let finding = if weak.is_empty() {
        Finding::pass("Content-Security-Policy", Some("present".to_owned()))
            .with_rule("security/csp")
    } else {
        Finding::warn(
            "Content-Security-Policy",
            Some(format!("allows {}", weak.join(", "))),
        )
        .with_rule("security/csp")
    };
    (finding, has_frame_ancestors)
}

fn cookie_issues(raw: &str) -> Option<String> {
    let mut parts = raw.split(';');
    let first = parts.next().unwrap_or("").trim();
    let name = first.split_once('=').map_or(first, |(k, _)| k.trim());
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = false;

    for attr in parts {
        let trimmed = attr.trim();
        if trimmed.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if trimmed.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if let Some((k, _)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("samesite")
        {
            same_site = true;
        }
    }

    let mut missing = Vec::new();
    if !secure {
        missing.push("Secure");
    }
    if !http_only {
        missing.push("HttpOnly");
    }
    if !same_site {
        missing.push("SameSite");
    }
    if missing.is_empty() {
        None
    } else {
        Some(format!("{name} missing {}", missing.join(", ")))
    }
}

#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_security(
    snapshot: &SiteSnapshot,
    http_redirects_to_https: Option<bool>,
    security_txt: Option<&str>,
    exposed_paths: &[ExposedPath],
) -> CheckReport {
    let mut findings = Vec::new();

    if snapshot.is_https() {
        findings.push(
            Finding::pass("HTTPS transport", Some(snapshot.final_url.to_string()))
                .with_rule("security/https"),
        );
    } else {
        findings.push(
            Finding::fail(
                "HTTPS transport",
                Some(format!("final URL is not HTTPS: {}", snapshot.final_url)),
            )
            .with_rule("security/https"),
        );
    }

    if let Some(redirects) = http_redirects_to_https {
        if redirects {
            findings.push(
                Finding::pass(
                    "HTTP to HTTPS redirect",
                    Some("HTTP upgrades to HTTPS".to_owned()),
                )
                .with_rule("security/http-redirect"),
            );
        } else {
            findings.push(
                Finding::warn(
                    "HTTP to HTTPS redirect",
                    Some("HTTP endpoint did not redirect to HTTPS".to_owned()),
                )
                .with_rule("security/http-redirect"),
            );
        }
    }

    findings.push(evaluate_hsts(snapshot));
    let (csp_finding, has_frame_ancestors) = evaluate_csp(snapshot);
    findings.push(csp_finding);

    match snapshot.header("x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => findings.push(
            Finding::pass("X-Content-Type-Options", Some("nosniff".to_owned()))
                .with_rule("security/x-content-type-options"),
        ),
        Some(v) => findings.push(
            Finding::warn(
                "X-Content-Type-Options",
                Some(format!("expected `nosniff`, got `{v}`")),
            )
            .with_rule("security/x-content-type-options"),
        ),
        None => findings.push(
            Finding::warn(
                "X-Content-Type-Options",
                Some("missing X-Content-Type-Options: nosniff".to_owned()),
            )
            .with_rule("security/x-content-type-options"),
        ),
    }

    match snapshot.header("x-frame-options") {
        Some(v)
            if matches!(
                v.trim().to_ascii_uppercase().as_str(),
                "DENY" | "SAMEORIGIN"
            ) =>
        {
            findings.push(
                Finding::pass("X-Frame-Options", Some(v.trim().to_owned()))
                    .with_rule("security/x-frame-options"),
            );
        }
        _ if has_frame_ancestors => {
            findings.push(
                Finding::pass(
                    "Clickjacking protection",
                    Some("protected via CSP frame-ancestors".to_owned()),
                )
                .with_rule("security/x-frame-options"),
            );
        }
        Some(v) => findings.push(
            Finding::warn("X-Frame-Options", Some(format!("unexpected value `{v}`")))
                .with_rule("security/x-frame-options"),
        ),
        None => findings.push(
            Finding::warn(
                "X-Frame-Options",
                Some("missing X-Frame-Options and CSP frame-ancestors".to_owned()),
            )
            .with_rule("security/x-frame-options"),
        ),
    }

    match snapshot.header("referrer-policy") {
        Some(v) if !v.trim().is_empty() => findings.push(
            Finding::pass("Referrer-Policy", Some(v.trim().to_owned()))
                .with_rule("security/referrer-policy"),
        ),
        _ => findings.push(
            Finding::warn(
                "Referrer-Policy",
                Some("missing Referrer-Policy".to_owned()),
            )
            .with_rule("security/referrer-policy"),
        ),
    }

    match snapshot.header("permissions-policy") {
        Some(v) if !v.trim().is_empty() => findings.push(
            Finding::pass("Permissions-Policy", Some("present".to_owned()))
                .with_rule("security/permissions-policy"),
        ),
        _ => findings.push(
            Finding::warn(
                "Permissions-Policy",
                Some("missing Permissions-Policy header".to_owned()),
            )
            .with_rule("security/permissions-policy"),
        ),
    }

    match snapshot.header("cross-origin-opener-policy") {
        Some(v) if !v.trim().is_empty() => findings.push(
            Finding::pass("Cross-Origin-Opener-Policy", Some(v.trim().to_owned()))
                .with_rule("security/coop"),
        ),
        _ => findings.push(
            Finding::warn(
                "Cross-Origin-Opener-Policy",
                Some("missing Cross-Origin-Opener-Policy header".to_owned()),
            )
            .with_rule("security/coop"),
        ),
    }

    if let Some(body) = security_txt {
        let has_contact = body
            .lines()
            .any(|l| l.trim().to_ascii_lowercase().starts_with("contact:"));
        if has_contact {
            findings.push(
                Finding::pass(
                    "security.txt",
                    Some("present with Contact field".to_owned()),
                )
                .with_rule("security/security-txt"),
            );
        } else {
            findings.push(
                Finding::warn(
                    "security.txt",
                    Some("present at /.well-known/security.txt but missing Contact:".to_owned()),
                )
                .with_rule("security/security-txt"),
            );
        }
    }

    let bad_cookies: Vec<String> = snapshot
        .headers_all("set-cookie")
        .into_iter()
        .filter_map(cookie_issues)
        .collect();
    if !bad_cookies.is_empty() {
        findings.push(
            Finding::warn(
                "Cookie flags",
                Some(format!(
                    "{} cookie(s) missing hardening flags",
                    bad_cookies.len()
                )),
            )
            .with_rule("security/cookies")
            .with_items(bad_cookies),
        );
    }

    if !exposed_paths.is_empty() {
        findings.push(
            Finding::fail(
                "Exposed sensitive paths",
                Some(format!(
                    "{} sensitive path(s) accessible",
                    exposed_paths.len()
                )),
            )
            .with_rule("security/exposed-paths")
            .with_items(
                exposed_paths
                    .iter()
                    .map(|p| format!("{} (HTTP {})", p.path, p.status))
                    .collect(),
            ),
        );
    }

    CheckReport::new("security", findings)
}

fn looks_like_exposed(resp: &TextFetch, marker: &str) -> bool {
    if !(200..300).contains(&resp.status) {
        return false;
    }
    let content_type = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map_or("", |(_, v)| v.as_str())
        .to_ascii_lowercase();
    if content_type.contains("text/html") && marker.is_empty() {
        return false;
    }
    if marker.is_empty() {
        return resp
            .body
            .lines()
            .any(|l| l.contains('=') && !l.trim_start().starts_with('<'));
    }
    resp.body.contains(marker)
}

/// Probes common sensitive paths (plus optional `extra_paths`) without following redirects.
pub async fn probe_exposed_paths(
    client: &SafeHttpClient,
    origin: &Url,
    extra_paths: &[String],
) -> Vec<ExposedPath> {
    let mut exposed = Vec::new();
    for (path, marker) in SENSITIVE_PATHS {
        if let Ok(target) = origin.join(path)
            && let Ok(resp) = client
                .fetch_text_no_redirect(&target, MAX_PROBE_BYTES)
                .await
            && looks_like_exposed(&resp, marker)
        {
            exposed.push(ExposedPath {
                path: (*path).to_owned(),
                status: resp.status,
            });
        }
    }
    for path in extra_paths {
        if let Ok(target) = origin.join(path)
            && let Ok(resp) = client
                .fetch_text_no_redirect(&target, MAX_PROBE_BYTES)
                .await
            && (200..300).contains(&resp.status)
        {
            exposed.push(ExposedPath {
                path: path.clone(),
                status: resp.status,
            });
        }
    }
    exposed
}
