#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use squelch::{Squelch, SquelchArgs, SquelchError};
use url::Url;

use sitecheck::audit::{
    AuditOptions, AuditReport, AuditSection, format_audit_text, run_audit, run_mail_audit,
};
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

fn emit_report(io: &Squelch, report: &AuditReport) -> ExitCode {
    if let Err(err) = io.emit(report, format_audit_text) {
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
    use clap::{CommandFactory as _, Parser};
    use squelch::{Format, render_llms, render_schema};

    use super::{Cli, Command};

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
}
