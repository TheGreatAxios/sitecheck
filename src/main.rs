#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;
use squelch::{Squelch, SquelchArgs, SquelchError, maybe_handle_discovery_from_args};
use url::Url;

use sitecheck::agent::{format_agent_text, run_agent};
use sitecheck::assets::{format_assets_text, run_assets};
use sitecheck::checks::indexnow::{format_indexnow_text, submit_indexnow};
use sitecheck::config::{Config, default_config_template};
use sitecheck::full::{format_full_text, run_full};
use sitecheck::intel::{format_intel_text, run_intel};
use sitecheck::mail::{format_mail_text, run_mail};
use sitecheck::rules::{RulesCatalog, format_rules_catalog};
use sitecheck::runner::{format_text, run_checks};
use sitecheck::security::{format_security_text, run_security};
use sitecheck::theme::{format_theme_text, run_theme};

#[derive(Debug, Parser)]
#[command(name = "sitecheck", version, about)]
struct Cli {
    #[command(flatten)]
    squelch: SquelchArgs,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run enabled health checks from a sitecheck.toml file.
    Run {
        /// Path to the sitecheck configuration file.
        #[arg(long, default_value = "sitecheck.toml")]
        config: PathBuf,
        /// Comma-separated list of check names to run.
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        /// Treat warnings as failures (non-zero exit code).
        #[arg(long)]
        strict: bool,
    },
    /// Generate a starter sitecheck.toml for a URL.
    Init {
        /// Base URL of the site (e.g. `<https://example.com/>`).
        url: Url,
        /// Output path for the generated config file.
        #[arg(long, default_value = "sitecheck.toml")]
        output: PathBuf,
    },
    /// List all cataloged rules (built-in checks and optional adapters) and their default severities.
    Rules,
    /// Submit site URLs to `IndexNow` (Bing, Yandex, Naver, Seznam) after deploy.
    Indexnow {
        /// Path to the sitecheck configuration file.
        #[arg(long, default_value = "sitecheck.toml")]
        config: PathBuf,
        /// Print the URLs and target endpoint without verifying the key file or submitting.
        #[arg(long)]
        dry_run: bool,
        /// Specific URL(s) to submit (repeatable; defaults to all same-origin URLs in /sitemap.xml).
        #[arg(long = "url")]
        urls: Vec<Url>,
    },
    /// Audit HTTP security headers, cookies, HTTPS redirects, and optional exposed paths.
    Security {
        /// Target URL to inspect.
        url: Url,
        /// Probe common exposed sensitive paths (e.g. /.env, /.git/HEAD).
        #[arg(long)]
        check_exposed: bool,
    },
    /// Audit domain email authentication (MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI).
    Mail {
        /// Target domain name (e.g. example.com).
        domain: String,
    },
    /// Audit HTML asset hygiene (images, lazy loading, blocking scripts, fonts, inline bloat).
    Assets {
        /// Target URL to inspect.
        url: Url,
    },
    /// Audit AI and agent readiness (robots.txt AI bots, llms.txt, JSON-LD, extractability).
    Agent {
        /// Target URL to inspect.
        url: Url,
    },
    /// Fingerprint tech stack, CDN/hosting, third-party scripts, and DNS/CAA/NS records.
    Intel {
        /// Target URL to inspect.
        url: Url,
    },
    /// Audit CSS design tokens, color palette, typography, viewport, and stylesheet hygiene.
    Theme {
        /// Target URL to inspect.
        url: Url,
    },
    /// Fetch a URL once and run core, security, assets, agent, intel, theme, and mail audits.
    Full {
        /// Target URL to audit.
        url: Url,
        /// Treat warnings as failures (non-zero exit code).
        #[arg(long)]
        strict: bool,
        /// Probe common exposed sensitive paths during the security check.
        #[arg(long)]
        check_exposed: bool,
    },
}

#[derive(Debug, Serialize)]
struct InitResult {
    url: String,
    output: String,
}

fn emit_pass_fail<T: Serialize>(
    io: &Squelch,
    value: &T,
    passed: bool,
    format_fn: impl FnOnce(&T) -> String,
) -> ExitCode {
    if let Err(err) = io.emit(value, format_fn) {
        return io.emit_error(&err);
    }
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::main]
async fn main() -> ExitCode {
    match maybe_handle_discovery_from_args::<Cli>() {
        Ok(true) => return ExitCode::SUCCESS,
        Ok(false) => {}
        Err(err) => {
            let io = Squelch::new(&SquelchArgs::default(), "sitecheck");
            return io.emit_error(&err);
        }
    }

    let cli = Cli::parse();

    match cli.command {
        Command::Rules => {
            let io = Squelch::new(&cli.squelch, "sitecheck rules");
            let catalog = RulesCatalog::builtin();
            match io.emit(&catalog, |_| format_rules_catalog()) {
                Ok(code) => code,
                Err(err) => io.emit_error(&err),
            }
        }
        Command::Init { url, output } => {
            let io = Squelch::new(&cli.squelch, "sitecheck init");
            if output.exists() {
                return io.emit_error(&SquelchError::new(
                    "ALREADY_EXISTS",
                    format!("{} already exists", output.display()),
                ));
            }
            let template = default_config_template(&url);
            if let Err(err) = fs::write(&output, template) {
                return io.emit_error(&SquelchError::io(format!(
                    "failed to write {}: {err}",
                    output.display()
                )));
            }
            let result = InitResult {
                url: url.to_string(),
                output: output.display().to_string(),
            };
            match io.emit(&result, |r| format!("Created {}", r.output)) {
                Ok(code) => code,
                Err(err) => io.emit_error(&err),
            }
        }
        Command::Run {
            config,
            only,
            strict,
        } => {
            let io = Squelch::new(&cli.squelch, "sitecheck run");
            let cfg = match Config::from_file(&config) {
                Ok(cfg) => cfg,
                Err(err) => {
                    return io.emit_error(&SquelchError::new("CONFIG_ERROR", err.to_string()));
                }
            };

            let summary = match run_checks(&cfg, &only, strict).await {
                Ok(summary) => summary,
                Err(err) => {
                    return io.emit_error(&SquelchError::new("CHECK_ERROR", err.to_string()));
                }
            };

            emit_pass_fail(&io, &summary, summary.passed, format_text)
        }
        Command::Indexnow {
            config,
            dry_run,
            urls,
        } => {
            let io = Squelch::new(&cli.squelch, "sitecheck indexnow");
            let cfg = match Config::from_file(&config) {
                Ok(cfg) => cfg,
                Err(err) => {
                    return io.emit_error(&SquelchError::new("CONFIG_ERROR", err.to_string()));
                }
            };

            let result = match submit_indexnow(&cfg, &urls, dry_run).await {
                Ok(result) => result,
                Err(err) => {
                    return io.emit_error(&SquelchError::new("INDEXNOW_ERROR", err.to_string()));
                }
            };

            match io.emit(&result, format_indexnow_text) {
                Ok(code) => code,
                Err(err) => io.emit_error(&err),
            }
        }
        Command::Security { url, check_exposed } => {
            let io = Squelch::new(&cli.squelch, "sitecheck security");
            match run_security(&url, check_exposed).await {
                Ok(report) => emit_pass_fail(&io, &report, report.passed, format_security_text),
                Err(err) => io.emit_error(&SquelchError::new("SECURITY_ERROR", err.to_string())),
            }
        }
        Command::Mail { domain } => {
            let io = Squelch::new(&cli.squelch, "sitecheck mail");
            match run_mail(&domain).await {
                Ok(report) => emit_pass_fail(&io, &report, report.passed, format_mail_text),
                Err(err) => io.emit_error(&SquelchError::new("MAIL_ERROR", err.to_string())),
            }
        }
        Command::Assets { url } => {
            let io = Squelch::new(&cli.squelch, "sitecheck assets");
            match run_assets(&url).await {
                Ok(report) => emit_pass_fail(&io, &report, report.passed, format_assets_text),
                Err(err) => io.emit_error(&SquelchError::new("ASSETS_ERROR", err.to_string())),
            }
        }
        Command::Agent { url } => {
            let io = Squelch::new(&cli.squelch, "sitecheck agent");
            match run_agent(&url).await {
                Ok(report) => emit_pass_fail(&io, &report, report.passed, format_agent_text),
                Err(err) => io.emit_error(&SquelchError::new("AGENT_ERROR", err.to_string())),
            }
        }
        Command::Intel { url } => {
            let io = Squelch::new(&cli.squelch, "sitecheck intel");
            match run_intel(&url).await {
                Ok(report) => emit_pass_fail(&io, &report, report.passed, format_intel_text),
                Err(err) => io.emit_error(&SquelchError::new("INTEL_ERROR", err.to_string())),
            }
        }
        Command::Theme { url } => {
            let io = Squelch::new(&cli.squelch, "sitecheck theme");
            match run_theme(&url).await {
                Ok(report) => emit_pass_fail(&io, &report, report.passed, format_theme_text),
                Err(err) => io.emit_error(&SquelchError::new("THEME_ERROR", err.to_string())),
            }
        }
        Command::Full {
            url,
            strict,
            check_exposed,
        } => {
            let io = Squelch::new(&cli.squelch, "sitecheck full");
            match run_full(&url, strict, check_exposed).await {
                Ok(report) => emit_pass_fail(&io, &report, report.passed, format_full_text),
                Err(err) => io.emit_error(&SquelchError::new("FULL_ERROR", err.to_string())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use squelch::{Format, render_discovery_from_iter};

    use super::{Cli, Command};

    #[test]
    fn cli_parses_squelch_flags_across_subcommands_without_collisions() {
        let run_cli = Cli::try_parse_from([
            "sitecheck",
            "run",
            "--strict",
            "--markdown",
            "--filter-output",
            "url,passed",
            "--token-limit",
            "120",
        ]);
        assert!(run_cli.is_ok());
        if let Ok(cli) = run_cli {
            assert_eq!(cli.squelch.resolved_format(), Format::Md);
            assert_eq!(cli.squelch.filter_output.as_deref(), Some("url,passed"));
            assert_eq!(cli.squelch.token_limit, Some(120));
            assert!(matches!(cli.command, Command::Run { strict: true, .. }));
        }

        let rules_cli = Cli::try_parse_from(["sitecheck", "rules", "--format", "toon"]);
        assert!(rules_cli.is_ok());
        if let Ok(cli) = rules_cli {
            assert_eq!(cli.squelch.resolved_format(), Format::Toon);
            assert!(matches!(cli.command, Command::Rules));
        }

        let indexnow_cli = Cli::try_parse_from(["sitecheck", "indexnow", "--dry-run", "--json"]);
        assert!(indexnow_cli.is_ok());
        if let Ok(cli) = indexnow_cli {
            assert_eq!(cli.squelch.resolved_format(), Format::Json);
            assert!(matches!(
                cli.command,
                Command::Indexnow { dry_run: true, .. }
            ));
        }

        let full_cli = Cli::try_parse_from([
            "sitecheck",
            "full",
            "https://example.com/",
            "--strict",
            "--check-exposed",
            "--json",
        ]);
        assert!(full_cli.is_ok());
        if let Ok(cli) = full_cli {
            assert_eq!(cli.squelch.resolved_format(), Format::Json);
            assert!(matches!(
                cli.command,
                Command::Full {
                    strict: true,
                    check_exposed: true,
                    ..
                }
            ));
        }

        let mail_cli = Cli::try_parse_from(["sitecheck", "mail", "example.com", "--markdown"]);
        assert!(mail_cli.is_ok());
        if let Ok(cli) = mail_cli {
            assert_eq!(cli.squelch.resolved_format(), Format::Md);
            assert!(matches!(cli.command, Command::Mail { .. }));
        }

        assert!(Cli::try_parse_from(["sitecheck", "run", "--json", "--markdown"]).is_err());
    }

    #[test]
    fn discovery_renders_llms_and_subcommand_schema() {
        let llms = render_discovery_from_iter::<Cli, _, _>(["sitecheck", "--llms"]);
        assert!(llms.is_ok());
        if let Ok(Some(rendered)) = llms {
            for sub in [
                "sitecheck",
                "run",
                "rules",
                "indexnow",
                "init",
                "security",
                "mail",
                "assets",
                "agent",
                "intel",
                "theme",
                "full",
            ] {
                assert!(rendered.contains(sub), "missing {sub} in --llms output");
            }
        } else {
            panic!("expected --llms discovery output");
        }

        let schema = render_discovery_from_iter::<Cli, _, _>(["sitecheck", "full", "--schema"]);
        assert!(schema.is_ok());
        if let Ok(Some(rendered)) = schema {
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(&rendered);
            assert!(parsed.is_ok());
            assert!(rendered.contains("check-exposed"));
            assert!(rendered.contains("strict"));
        } else {
            panic!("expected full --schema discovery output");
        }
    }
}
