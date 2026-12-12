use serde::Serialize;
use url::Url;

use crate::check::{CheckError, CheckReport, Finding, Severity, format_audit_findings_text};
use crate::snapshot::{PageSnapshot, SafeHttpClient, TextFetch};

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
pub struct CookieAudit {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExposedPath {
    pub path: String,
    pub status: u16,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityReport {
    pub url: String,
    pub https: bool,
    pub http_redirects_to_https: Option<bool>,
    pub cookies: Vec<CookieAudit>,
    pub exposed_paths: Vec<ExposedPath>,
    pub passed: bool,
    pub findings: Vec<Finding>,
}

impl SecurityReport {
    #[must_use]
    pub fn to_check_report(&self) -> CheckReport {
        CheckReport::new("security", self.findings.clone())
    }
}

fn parse_hsts_max_age(value: &str) -> Option<u64> {
    for part in value.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("max-age")
        {
            return v.trim().trim_matches('"').parse::<u64>().ok();
        }
    }
    None
}

fn evaluate_hsts(snapshot: &PageSnapshot) -> Finding {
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

fn evaluate_csp(snapshot: &PageSnapshot) -> (Finding, bool) {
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

fn parse_cookie(raw: &str) -> CookieAudit {
    let mut parts = raw.split(';');
    let first = parts.next().unwrap_or("").trim();
    let name = first
        .split_once('=')
        .map_or(first, |(k, _)| k.trim())
        .to_owned();

    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;

    for attr in parts {
        let trimmed = attr.trim();
        if trimmed.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if trimmed.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("samesite")
        {
            same_site = Some(v.trim().to_owned());
        }
    }

    CookieAudit {
        name,
        secure,
        http_only,
        same_site,
    }
}

#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_security(
    snapshot: &PageSnapshot,
    http_redirects_to_https: Option<bool>,
    exposed_paths: Vec<ExposedPath>,
) -> SecurityReport {
    let mut findings = Vec::new();
    let https = snapshot.is_https();

    if https {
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

    if let Some(powered_by) = snapshot.header("x-powered-by")
        && !powered_by.trim().is_empty()
    {
        findings.push(
            Finding::warn(
                "X-Powered-By disclosure",
                Some(format!("exposes `{}`", powered_by.trim())),
            )
            .with_rule("security/server-disclosure"),
        );
    }

    let cookies: Vec<CookieAudit> = snapshot
        .headers_all("set-cookie")
        .into_iter()
        .map(parse_cookie)
        .collect();

    if !cookies.is_empty() {
        let mut weak_cookies = Vec::new();
        for cookie in &cookies {
            let mut missing = Vec::new();
            if !cookie.secure {
                missing.push("Secure");
            }
            if !cookie.http_only {
                missing.push("HttpOnly");
            }
            if cookie.same_site.is_none() {
                missing.push("SameSite");
            }
            if !missing.is_empty() {
                weak_cookies.push(format!("{} (missing {})", cookie.name, missing.join(", ")));
            }
        }
        if weak_cookies.is_empty() {
            findings.push(
                Finding::pass(
                    "Cookie flags",
                    Some(format!(
                        "{} cookie(s) set Secure, HttpOnly, SameSite",
                        cookies.len()
                    )),
                )
                .with_rule("security/cookies"),
            );
        } else {
            findings.push(
                Finding::warn(
                    "Cookie flags",
                    Some(format!(
                        "{} cookie(s) missing hardening flags",
                        weak_cookies.len()
                    )),
                )
                .with_rule("security/cookies")
                .with_items(weak_cookies),
            );
        }
    }

    if !exposed_paths.is_empty() {
        let items = exposed_paths
            .iter()
            .map(|p| format!("{} (HTTP {})", p.path, p.status))
            .collect();
        findings.push(
            Finding::fail(
                "Exposed sensitive paths",
                Some(format!(
                    "{} sensitive path(s) accessible",
                    exposed_paths.len()
                )),
            )
            .with_rule("security/exposed-paths")
            .with_items(items),
        );
    }

    let passed = !findings.iter().any(|f| f.severity == Severity::Fail);

    SecurityReport {
        url: snapshot.final_url.to_string(),
        https,
        http_redirects_to_https,
        cookies,
        exposed_paths,
        passed,
        findings,
    }
}

fn is_env_assignment_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    let trimmed = trimmed
        .strip_prefix("export ")
        .unwrap_or(trimmed)
        .trim_start();
    let Some((key, _val)) = trimmed.split_once('=') else {
        return false;
    };
    let bytes = key.as_bytes();
    bytes.len() >= 2
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn has_env_assignment(body: &str) -> bool {
    body.lines().any(is_env_assignment_line)
}

fn matches_exposed_path(path: &str, signature: &str, fetched: &TextFetch) -> bool {
    if fetched.status != 200 || fetched.final_url.path() != path {
        return false;
    }
    let is_html = fetched
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("text/html"));
    if path == "/.env" {
        return !is_html && has_env_assignment(&fetched.body);
    }
    fetched.body.contains(signature)
        && (path == "/phpinfo.php" || path == "/server-status" || !is_html)
}

pub async fn probe_exposed_paths(client: &SafeHttpClient, origin: &Url) -> Vec<ExposedPath> {
    let mut exposed = Vec::new();
    for (path, signature) in SENSITIVE_PATHS {
        let Ok(target) = origin.join(path) else {
            continue;
        };
        let Ok(fetched) = client
            .fetch_text_no_redirect(&target, MAX_PROBE_BYTES)
            .await
        else {
            continue;
        };
        if matches_exposed_path(path, signature, &fetched) {
            exposed.push(ExposedPath {
                path: (*path).to_owned(),
                status: fetched.status,
            });
        }
    }
    exposed
}

pub async fn run_security(url: &Url, check_exposed: bool) -> Result<SecurityReport, CheckError> {
    let client = SafeHttpClient::default();
    let snapshot = client.fetch_page(url).await?;
    let http_redirect = client
        .check_http_redirects_to_https(&snapshot.final_url)
        .await;
    let exposed = if check_exposed {
        match snapshot.origin_url() {
            Some(origin) => probe_exposed_paths(&client, &origin).await,
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };
    Ok(analyze_security(&snapshot, http_redirect, exposed))
}

#[must_use]
pub fn format_security_text(report: &SecurityReport) -> String {
    format_audit_findings_text(
        &format!("sitecheck security {}", report.url),
        &report.findings,
    )
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::{ExposedPath, analyze_security, has_env_assignment, matches_exposed_path};
    use crate::check::Severity;
    use crate::snapshot::{PageSnapshot, TextFetch};

    fn sample_snapshot(url: &str, headers: Vec<(&str, &str)>) -> PageSnapshot {
        let parsed = Url::parse(url).expect("valid url");
        PageSnapshot {
            requested_url: parsed.clone(),
            final_url: parsed,
            status: 200,
            redirect_chain: Vec::new(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            body: "<html></html>".to_owned(),
            elapsed_ms: 12,
        }
    }

    #[test]
    fn passes_hardened_https_snapshot_and_cookies() {
        let snap = sample_snapshot(
            "https://example.com/",
            vec![
                (
                    "strict-transport-security",
                    "max-age=31536000; includeSubDomains; preload",
                ),
                (
                    "content-security-policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "strict-origin-when-cross-origin"),
                ("permissions-policy", "camera=(), microphone=()"),
                ("cross-origin-opener-policy", "same-origin"),
                ("set-cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax"),
            ],
        );
        let report = analyze_security(&snap, Some(true), Vec::new());
        assert!(report.passed);
        assert_eq!(report.cookies.len(), 1);
        assert!(report.cookies[0].secure);
        assert!(report.cookies[0].http_only);
        assert!(report.findings.iter().all(|f| f.severity == Severity::Pass));
    }

    #[test]
    fn flags_insecure_http_weak_cookies_and_exposed_paths() {
        let snap = sample_snapshot(
            "http://example.test/",
            vec![
                (
                    "content-security-policy",
                    "default-src 'self' 'unsafe-inline'",
                ),
                ("set-cookie", "session=123"),
                ("x-powered-by", "PHP/8.1"),
            ],
        );
        let report = analyze_security(
            &snap,
            Some(false),
            vec![ExposedPath {
                path: "/.env".to_owned(),
                status: 200,
            }],
        );
        assert!(!report.passed);
        assert!(
            report.findings.iter().any(
                |f| f.rule.as_deref() == Some("security/https") && f.severity == Severity::Fail
            )
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("security/exposed-paths")
                    && f.severity == Severity::Fail)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("security/cookies")
                    && f.severity == Severity::Warn)
        );
    }

    #[test]
    fn env_detection_requires_real_key_value_and_exact_200_path() {
        assert!(has_env_assignment("DATABASE_URL=postgres://user@host/db\n"));
        assert!(has_env_assignment("export API_KEY=secret123\n"));
        assert!(!has_env_assignment("not found: foo=bar"));
        assert!(!has_env_assignment("A=1"));
        assert!(!has_env_assignment("a_key=value"));

        let ok_env = TextFetch {
            final_url: Url::parse("https://example.com/.env").expect("valid url"),
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: "SECRET_KEY=abc123\n".to_owned(),
        };
        assert!(matches_exposed_path("/.env", "", &ok_env));

        let redirected_env = TextFetch {
            final_url: Url::parse("https://example.com/").expect("valid url"),
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: "SECRET_KEY=abc123\n".to_owned(),
        };
        assert!(!matches_exposed_path("/.env", "", &redirected_env));

        let status_302 = TextFetch {
            final_url: Url::parse("https://example.com/.env").expect("valid url"),
            status: 302,
            headers: vec![("location".to_owned(), "/login".to_owned())],
            body: "SECRET_KEY=abc123\n".to_owned(),
        };
        assert!(!matches_exposed_path("/.env", "", &status_302));

        let non_env_equals = TextFetch {
            final_url: Url::parse("https://example.com/.env").expect("valid url"),
            status: 200,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: "error=not_found".to_owned(),
        };
        assert!(!matches_exposed_path("/.env", "", &non_env_equals));
    }
}
