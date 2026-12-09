use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use crate::check::{Check, CheckContext, CheckError, CheckReport, Finding, Severity};
use crate::config::{Config, RuleLevel};

#[derive(Debug, Serialize)]
pub struct RunSummary {
    pub url: String,
    pub passed: bool,
    pub reports: Vec<CheckReport>,
}

/// Applies per-rule severity overrides from `[rules]` to a `CheckReport`.
pub fn apply_rule_overrides(report: &mut CheckReport, rules: &BTreeMap<String, RuleLevel>) {
    if rules.is_empty() {
        return;
    }

    report.findings.retain_mut(|finding| {
        let Some(rule_id) = finding.rule.as_deref() else {
            return true;
        };
        let level = rules.get(rule_id).copied().or_else(|| {
            if rule_id.starts_with("a11y/") {
                rules.get("a11y/wcag").copied()
            } else if rule_id.starts_with("axe/") {
                rules.get("axe/wcag").copied()
            } else {
                None
            }
        });
        let Some(level) = level else {
            return true;
        };

        match level {
            RuleLevel::Off => false,
            RuleLevel::Warn => {
                if finding.severity == Severity::Fail {
                    finding.severity = Severity::Warn;
                }
                true
            }
            RuleLevel::Error => {
                if finding.severity == Severity::Warn {
                    finding.severity = Severity::Fail;
                }
                true
            }
        }
    });
}

async fn execute_checks(
    ctx: &CheckContext,
    checks: Vec<Box<dyn Check>>,
    rules: &BTreeMap<String, RuleLevel>,
    strict: bool,
) -> RunSummary {
    let mut reports = Vec::with_capacity(checks.len());
    for check in checks {
        let name = check.name();
        let mut report = match check.run(ctx).await {
            Ok(report) => report,
            Err(err) => CheckReport::new(
                name,
                vec![
                    Finding::fail(format!("{name} check error"), Some(err.to_string()))
                        .with_rule(format!("{name}/error")),
                ],
            ),
        };
        apply_rule_overrides(&mut report, rules);
        reports.push(report);
    }

    let has_failures = reports.iter().any(CheckReport::has_failures);
    let has_warnings = reports.iter().any(CheckReport::has_warnings);
    let passed = !(has_failures || strict && has_warnings);

    RunSummary {
        url: ctx.base_url.to_string(),
        passed,
        reports,
    }
}

pub async fn run_checks(
    config: &Config,
    only: &[String],
    strict: bool,
) -> Result<RunSummary, CheckError> {
    let ctx = CheckContext::new(config.url.clone())?;
    let all_checks = config.enabled_checks();

    if all_checks.is_empty() {
        return Err(CheckError::Config(
            "no checks enabled in sitecheck.toml".to_owned(),
        ));
    }

    let selected: Vec<_> = if only.is_empty() {
        all_checks
    } else {
        for requested in only {
            if !all_checks.iter().any(|c| c.name() == requested) {
                return Err(CheckError::Config(format!(
                    "requested check `{requested}` is not enabled in config"
                )));
            }
        }
        all_checks
            .into_iter()
            .filter(|c| only.iter().any(|name| name == c.name()))
            .collect()
    };

    Ok(execute_checks(&ctx, selected, &config.rules, strict).await)
}

#[must_use]
pub fn format_text(summary: &RunSummary) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "sitecheck {}", summary.url);

    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;

    for report in &summary.reports {
        let _ = writeln!(out, "\n[{}] {}", report.status().tag(), report.name);
        for finding in &report.findings {
            match finding.severity {
                Severity::Pass => pass_count += 1,
                Severity::Warn => warn_count += 1,
                Severity::Fail => fail_count += 1,
            }
            match (&finding.rule, &finding.detail) {
                (Some(rule), Some(detail)) => {
                    let _ = writeln!(
                        out,
                        "  [{}] {rule} — {}: {detail}",
                        finding.severity.tag(),
                        finding.title
                    );
                }
                (Some(rule), None) => {
                    let _ = writeln!(
                        out,
                        "  [{}] {rule} — {}",
                        finding.severity.tag(),
                        finding.title
                    );
                }
                (None, Some(detail)) => {
                    let _ = writeln!(
                        out,
                        "  [{}] {}: {detail}",
                        finding.severity.tag(),
                        finding.title
                    );
                }
                (None, None) => {
                    let _ = writeln!(out, "  [{}] {}", finding.severity.tag(), finding.title);
                }
            }
            for item in &finding.items {
                let _ = writeln!(out, "    - {item}");
            }
            if let Some(docs_url) = &finding.docs_url {
                let _ = writeln!(out, "    docs: {docs_url}");
            }
        }
    }

    let overall = if summary.passed { "PASSED" } else { "FAILED" };
    let _ = writeln!(
        out,
        "\nResult: {overall} ({pass_count} pass, {warn_count} warn, {fail_count} fail)"
    );
    out
}

fn escape_md_cell(value: &str) -> String {
    value.replace(['\r', '\n'], " ").replace('|', "\\|")
}

#[must_use]
pub fn format_markdown(summary: &RunSummary) -> String {
    let mut pass_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;
    for report in &summary.reports {
        for finding in &report.findings {
            match finding.severity {
                Severity::Pass => pass_count += 1,
                Severity::Warn => warn_count += 1,
                Severity::Fail => fail_count += 1,
            }
        }
    }

    let overall = if summary.passed { "PASSED" } else { "FAILED" };
    let mut out = String::new();
    let _ = writeln!(out, "# Sitecheck Report — {}\n", summary.url);
    let _ = writeln!(
        out,
        "**Result:** {overall} ({pass_count} pass, {warn_count} warn, {fail_count} fail)\n"
    );

    if pass_count + warn_count + fail_count == 0 {
        let _ = writeln!(out, "No findings reported.");
        return out;
    }

    let _ = writeln!(out, "| Check | Status | Rule | Finding |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for report in &summary.reports {
        for finding in &report.findings {
            let rule_cell = finding
                .rule
                .as_deref()
                .map_or_else(|| "-".to_owned(), |r| format!("`{}`", escape_md_cell(r)));
            let message = match &finding.detail {
                Some(detail) => format!("{}: {detail}", finding.title),
                None => finding.title.clone(),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                escape_md_cell(&report.name),
                finding.severity.tag(),
                rule_cell,
                escape_md_cell(&message),
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use async_trait::async_trait;
    use url::Url;

    use super::{RunSummary, apply_rule_overrides, execute_checks, format_markdown, format_text};
    use crate::check::{Check, CheckContext, CheckError, CheckReport, Finding, Severity};
    use crate::config::RuleLevel;

    #[test]
    fn applies_off_warn_and_error_rule_overrides() {
        let mut report = CheckReport::new(
            "seo",
            vec![
                Finding::warn("apple-touch-icon", Some("missing".to_owned()))
                    .with_rule("seo/apple-touch-icon"),
                Finding::fail("soft 404", Some("returned 200".to_owned()))
                    .with_rule("http/soft-404"),
                Finding::warn("CSP", Some("missing".to_owned())).with_rule("security/csp"),
                Finding::pass("HSTS", Some("max-age=31536000".to_owned()))
                    .with_rule("security/hsts"),
                Finding::pass("untouched", None),
            ],
        );

        let rules = BTreeMap::from([
            ("seo/apple-touch-icon".to_owned(), RuleLevel::Off),
            ("http/soft-404".to_owned(), RuleLevel::Warn),
            ("security/csp".to_owned(), RuleLevel::Error),
            ("security/hsts".to_owned(), RuleLevel::Error),
        ]);

        apply_rule_overrides(&mut report, &rules);

        assert_eq!(report.findings.len(), 4);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("seo/apple-touch-icon"))
        );
        assert_eq!(report.findings[0].severity, Severity::Warn);
        assert_eq!(report.findings[1].severity, Severity::Fail);
        assert_eq!(report.findings[2].severity, Severity::Pass);
        assert_eq!(report.findings[3].severity, Severity::Pass);
    }

    #[test]
    fn formats_rule_ids_in_text_output() {
        let summary = RunSummary {
            url: "https://example.com/".to_owned(),
            passed: true,
            reports: vec![CheckReport::new(
                "seo",
                vec![
                    Finding::warn("apple-touch-icon", Some("missing".to_owned()))
                        .with_rule("seo/apple-touch-icon"),
                ],
            )],
        };

        let rendered = format_text(&summary);
        assert!(rendered.contains("[WARN] seo/apple-touch-icon — apple-touch-icon: missing"));
    }

    #[test]
    fn formats_markdown_report_with_summary_and_check_table() {
        let summary = RunSummary {
            url: "https://example.com/".to_owned(),
            passed: false,
            reports: vec![
                CheckReport::new(
                    "http",
                    vec![
                        Finding::pass("homepage", Some("HTTP 200".to_owned()))
                            .with_rule("http/homepage-status"),
                    ],
                ),
                CheckReport::new(
                    "seo",
                    vec![
                        Finding::warn("apple-touch-icon", Some("missing".to_owned()))
                            .with_rule("seo/apple-touch-icon"),
                        Finding::fail("title", Some("missing | empty".to_owned()))
                            .with_rule("seo/title"),
                    ],
                ),
            ],
        };

        let rendered = format_markdown(&summary);
        assert!(rendered.starts_with("# Sitecheck Report — https://example.com/\n"));
        assert!(rendered.contains("**Result:** FAILED (1 pass, 1 warn, 1 fail)"));
        assert!(rendered.contains("| Check | Status | Rule | Finding |"));
        assert!(rendered.contains("| http | PASS | `http/homepage-status` | homepage: HTTP 200 |"));
        assert!(rendered.contains("| seo | WARN | `seo/apple-touch-icon` | apple-touch-icon: missing |"));
        assert!(rendered.contains("| seo | FAIL | `seo/title` | title: missing \\| empty |"));
    }

    #[test]
    fn applies_axe_wcag_fallback_override_with_exact_precedence() {
        let mut report = CheckReport::new(
            "axe",
            vec![
                Finding::fail("Images must have alt text", None).with_rule("axe/image-alt"),
                Finding::fail("Color contrast", None).with_rule("axe/color-contrast"),
                Finding::fail("Homepage status", None).with_rule("http/homepage-status"),
            ],
        );

        let warn_rules = BTreeMap::from([
            ("axe/wcag".to_owned(), RuleLevel::Warn),
            ("axe/color-contrast".to_owned(), RuleLevel::Off),
        ]);
        apply_rule_overrides(&mut report, &warn_rules);

        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].rule.as_deref(), Some("axe/image-alt"));
        assert_eq!(report.findings[0].severity, Severity::Warn);
        assert_eq!(
            report.findings[1].rule.as_deref(),
            Some("http/homepage-status")
        );
        assert_eq!(report.findings[1].severity, Severity::Fail);

        let off_rules = BTreeMap::from([("axe/wcag".to_owned(), RuleLevel::Off)]);
        apply_rule_overrides(&mut report, &off_rules);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(
            report.findings[0].rule.as_deref(),
            Some("http/homepage-status")
        );
    }

    #[test]
    fn applies_a11y_wcag_fallback_override_with_exact_precedence() {
        let mut report = CheckReport::new(
            "a11y",
            vec![
                Finding::fail("Images must have alt text", None).with_rule("a11y/image-alt"),
                Finding::fail("html must have lang", None).with_rule("a11y/html-has-lang"),
            ],
        );

        let rules = BTreeMap::from([
            ("a11y/wcag".to_owned(), RuleLevel::Warn),
            ("a11y/html-has-lang".to_owned(), RuleLevel::Off),
        ]);
        apply_rule_overrides(&mut report, &rules);

        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule.as_deref(), Some("a11y/image-alt"));
        assert_eq!(report.findings[0].severity, Severity::Warn);
    }

    struct FailingCheck;
    #[async_trait]
    impl Check for FailingCheck {
        fn name(&self) -> &'static str {
            "pagespeed"
        }

        async fn run(&self, _ctx: &CheckContext) -> Result<CheckReport, CheckError> {
            Err(CheckError::Config("missing PSI_API_KEY".to_owned()))
        }
    }

    struct PassingCheck;
    #[async_trait]
    impl Check for PassingCheck {
        fn name(&self) -> &'static str {
            "http"
        }

        async fn run(&self, _ctx: &CheckContext) -> Result<CheckReport, CheckError> {
            Ok(CheckReport::new(
                self.name(),
                vec![
                    Finding::pass("homepage", Some("HTTP 200".to_owned()))
                        .with_rule("http/homepage-status"),
                ],
            ))
        }
    }

    #[tokio::test]
    async fn isolates_check_errors_and_continues_remaining_checks() {
        let ctx = CheckContext::new(Url::parse("https://example.com/").expect("valid url"))
            .expect("valid context");
        let checks: Vec<Box<dyn Check>> = vec![Box::new(FailingCheck), Box::new(PassingCheck)];

        let summary = execute_checks(&ctx, checks, &BTreeMap::new(), false).await;

        assert!(!summary.passed);
        assert_eq!(summary.reports.len(), 2);
        assert_eq!(summary.reports[0].name, "pagespeed");
        assert_eq!(summary.reports[0].findings.len(), 1);
        assert_eq!(summary.reports[0].findings[0].severity, Severity::Fail);
        assert_eq!(
            summary.reports[0].findings[0].rule.as_deref(),
            Some("pagespeed/error")
        );
        assert!(
            summary.reports[0].findings[0]
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("missing PSI_API_KEY"))
        );

        assert_eq!(summary.reports[1].name, "http");
        assert_eq!(summary.reports[1].findings.len(), 1);
        assert_eq!(summary.reports[1].findings[0].severity, Severity::Pass);
    }
}
