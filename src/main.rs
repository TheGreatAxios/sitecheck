#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use squelch::style::{Align, Badge, Bar, Card, Color, Palette, Style, Table};
use squelch::{Squelch, SquelchArgs, SquelchError};
use url::Url;

use sitecheck::audit::{AuditOptions, AuditReport, AuditSection, run_audit, run_mail_audit};
use sitecheck::check::{CheckReport, Severity};
use sitecheck::config::Config;

#[derive(Debug, Parser)]
#[command(
    name = "sitecheck",
    version,
    about = "Fast, SSRF-pinned website auditor from a single fetch."
)]
struct Cli {
    #[command(flatten)]
    squelch: SquelchArgs,

    /// Target URL to audit (or omit when `url` is set in --config).
    url: Option<Url>,

    /// Comma-separated sections to run (http,seo,a11y,security,assets,agent,intel,theme,mail).
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,

    /// Treat warnings as failures (non-zero exit code).
    #[arg(long, global = true)]
    strict: bool,

    /// Probe common exposed sensitive paths (e.g. /.env, /.git/HEAD).
    #[arg(long)]
    check_exposed: bool,

    /// Optional path to a sitecheck.toml configuration file.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Audit domain email authentication (MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI).
    Mail {
        /// Target domain name (e.g. example.com).
        domain: String,
    },
}

fn severity_badge(severity: Severity) -> String {
    let (fg, bg) = match severity {
        Severity::Pass => (Color::Ansi(0), Palette::SUCCESS),
        Severity::Warn => (Color::Ansi(0), Palette::WARN),
        Severity::Fail => (Color::Ansi(15), Palette::ERROR),
    };
    Badge::new(severity.tag()).fg(fg).bg(bg).render()
}

fn ratio_f64(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        return 1.0;
    }
    let num = f64::from(u32::try_from(numerator).unwrap_or(u32::MAX));
    let den = f64::from(u32::try_from(denominator).unwrap_or(u32::MAX));
    num / den
}

fn format_overview_table(sections: &[CheckReport], bold: &Style) -> String {
    let mut overview = Table::new(["Section", "Status", "Pass", "Warn", "Fail"])
        .align_col(2, Align::Right)
        .align_col(3, Align::Right)
        .align_col(4, Align::Right);
    for section in sections {
        let mut s_pass = 0usize;
        let mut s_warn = 0usize;
        let mut s_fail = 0usize;
        for finding in &section.findings {
            match finding.severity {
                Severity::Pass => s_pass += 1,
                Severity::Warn => s_warn += 1,
                Severity::Fail => s_fail += 1,
            }
        }
        overview = overview.row([
            bold.render(&section.name),
            severity_badge(section.status()),
            s_pass.to_string(),
            s_warn.to_string(),
            s_fail.to_string(),
        ]);
    }
    overview.render()
}

fn format_section_table(section: &CheckReport, bold: &Style, muted: &Style) -> String {
    let mut table = Table::new(["Status", "Rule", "Check", "Detail"]);
    for finding in &section.findings {
        let rule = finding
            .rule
            .as_deref()
            .map_or_else(|| muted.render("—"), |r| muted.render(r));
        let title = if finding.severity == Severity::Pass {
            finding.title.clone()
        } else {
            bold.render(&finding.title)
        };
        let mut detail_lines = Vec::new();
        if let Some(detail) = &finding.detail {
            detail_lines.push(detail.clone());
        }
        for item in &finding.items {
            detail_lines.push(format!("• {item}"));
        }
        let detail = if detail_lines.is_empty() {
            muted.render("—")
        } else {
            detail_lines.join("\n")
        };
        table = table.row([severity_badge(finding.severity), rule, title, detail]);
    }
    table.render()
}

fn format_audit_tty(report: &AuditReport) -> String {
    let muted = Style::new().fg(Palette::MUTED);
    let bold = Style::new().bold();

    let status_badge = if report.passed {
        Badge::new("PASSED")
            .fg(Color::Ansi(0))
            .bg(Palette::SUCCESS)
            .render()
    } else {
        Badge::new("FAILED")
            .fg(Color::Ansi(15))
            .bg(Palette::ERROR)
            .render()
    };

    let total = report
        .counts
        .pass
        .saturating_add(report.counts.warn)
        .saturating_add(report.counts.fail);
    let pass_ratio = ratio_f64(report.counts.pass, total);
    let pct = (pass_ratio * 100.0).round();
    let bar_fg = if report.counts.fail > 0 {
        Palette::ERROR
    } else if report.counts.warn > 0 {
        Palette::WARN
    } else {
        Palette::SUCCESS
    };
    let bar = Bar::new(pass_ratio, 20).fill_fg(bar_fg).render();

    let sep = muted.render("·");
    let target_line = if report.status > 0 {
        format!(
            "{}  {sep}  HTTP {}  {sep}  {}",
            bold.render(&report.url),
            report.status,
            muted.render(&format!("{} ms", report.elapsed_ms))
        )
    } else {
        format!("{} {}", muted.render("mail"), bold.render(&report.url))
    };

    let counts_line = format!(
        "{}  {sep}  {}  {sep}  {}",
        Style::new()
            .fg(Palette::SUCCESS)
            .bold()
            .render(&format!("{} pass", report.counts.pass)),
        Style::new()
            .fg(Palette::WARN)
            .bold()
            .render(&format!("{} warn", report.counts.warn)),
        Style::new()
            .fg(Palette::ERROR)
            .bold()
            .render(&format!("{} fail", report.counts.fail)),
    );

    let card_border = if report.passed {
        Palette::BORDER
    } else {
        Palette::ERROR
    };
    let card = Card::new("sitecheck")
        .border_fg(card_border)
        .line(target_line)
        .line(format!("{status_badge}  {bar}  {pct:.0}%"))
        .line(counts_line)
        .render();

    let mut out = String::new();
    let _ = writeln!(out, "{card}");

    if report.sections.len() > 1 {
        let _ = writeln!(out, "\n{}", format_overview_table(&report.sections, &bold));
    }

    for section in &report.sections {
        let _ = writeln!(
            out,
            "\n{} {}",
            severity_badge(section.status()),
            bold.render(&section.name)
        );
        let _ = writeln!(out, "{}", format_section_table(section, &bold, &muted));
    }

    out
}

fn emit_report(io: &Squelch, report: &AuditReport) -> ExitCode {
    if let Err(err) = io.emit(report, format_audit_tty) {
        return io.emit_error(&err);
    }
    if report.passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = squelch::parse::<Cli>();
    let io = Squelch::new(&cli.squelch);

    let cfg = match &cli.config {
        Some(path) => match Config::from_file(path) {
            Ok(c) => c,
            Err(err) => {
                return io.emit_error(&SquelchError::new("CONFIG_ERROR", err.to_string()));
            }
        },
        None => Config::default(),
    };

    let strict = cli.strict || cfg.strict;

    if let Some(Command::Mail { domain }) = cli.command {
        return match run_mail_audit(&domain, &cfg.rules, strict).await {
            Ok(report) => emit_report(&io, &report),
            Err(err) => io.emit_error(&SquelchError::new("MAIL_ERROR", err.to_string())),
        };
    }

    let Some(url) = cli.url.or(cfg.url) else {
        return io.emit_error(&SquelchError::new(
            "MISSING_URL",
            "provide a target URL (e.g. `sitecheck https://example.com`) or set `url` in --config",
        ));
    };

    let only_names = if cli.only.is_empty() {
        &cfg.only
    } else {
        &cli.only
    };
    let only = match AuditSection::parse_list(only_names) {
        Ok(sections) => sections,
        Err(err) => return io.emit_error(&SquelchError::new("CONFIG_ERROR", err.to_string())),
    };

    let opts = AuditOptions {
        only,
        strict,
        check_exposed: cli.check_exposed || cfg.check_exposed,
        extra_paths: cfg.extra_paths,
        rules: cfg.rules,
    };

    match run_audit(&url, &opts).await {
        Ok(report) => emit_report(&io, &report),
        Err(err) => io.emit_error(&SquelchError::new("AUDIT_ERROR", err.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use clap::{CommandFactory as _, Parser};
    use sitecheck::audit::AuditReport;
    use sitecheck::check::{CheckReport, Finding};
    use squelch::style::strip_ansi;
    use squelch::{Format, Squelch, SquelchArgs, render_llms, render_schema};

    use super::{Cli, Command, format_audit_tty};

    #[test]
    fn parses_url_flags_and_mail_subcommand() {
        let web = Cli::try_parse_from([
            "sitecheck",
            "https://example.com/",
            "--only",
            "http,seo,a11y",
            "--strict",
            "--check-exposed",
            "--json",
        ])
        .expect("web args");
        assert_eq!(web.squelch.resolved_format(), Format::Json);
        assert_eq!(
            web.url.as_ref().map(url::Url::as_str),
            Some("https://example.com/")
        );
        assert_eq!(web.only, vec!["http", "seo", "a11y"]);
        assert!(web.strict);
        assert!(web.check_exposed);
        assert!(web.command.is_none());

        let mail = Cli::try_parse_from(["sitecheck", "mail", "example.com", "--format", "toon"])
            .expect("mail args");
        assert_eq!(mail.squelch.resolved_format(), Format::Toon);
        assert!(matches!(mail.command, Some(Command::Mail { .. })));
    }

    #[test]
    fn renders_llms_and_schema_discovery() {
        let cmd = Cli::command();
        let llms = render_llms(&cmd);
        assert!(llms.contains("sitecheck"));
        assert!(llms.contains("mail"));

        let schema = render_schema(&cmd, &[]);
        assert!(schema.is_object());
    }

    #[test]
    fn renders_styled_tty_report_and_preserves_machine_formats() {
        let report = AuditReport::from_sections(
            "https://example.com/".to_owned(),
            200,
            42,
            vec![
                CheckReport::new(
                    "http",
                    vec![
                        Finding::pass("HTTP 200 OK", Some("42 ms".to_owned()))
                            .with_rule("http/status"),
                    ],
                ),
                CheckReport::new(
                    "security",
                    vec![
                        Finding::warn("Missing CSP", Some("No Content-Security-Policy".to_owned()))
                            .with_rule("security/csp"),
                    ],
                ),
            ],
            &BTreeMap::new(),
            false,
        );

        let tty = Squelch::with_tty(&SquelchArgs::default(), true)
            .render_to_string(&report, format_audit_tty)
            .expect("tty render");
        let plain = strip_ansi(&tty);
        assert!(plain.contains('╭'));
        assert!(plain.contains("sitecheck"));
        assert!(plain.contains("PASSED"));
        assert!(plain.contains("http/status"));
        assert!(plain.contains("security/csp"));

        let toon = Squelch::with_tty(&SquelchArgs::default(), false)
            .render_to_string(&report, format_audit_tty)
            .expect("toon render");
        assert!(toon.contains("https://example.com/"));

        let json_args = SquelchArgs {
            json: true,
            ..SquelchArgs::default()
        };
        let json = Squelch::with_tty(&json_args, true)
            .render_to_string(&report, format_audit_tty)
            .expect("json render");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed["passed"], true);
    }
}
