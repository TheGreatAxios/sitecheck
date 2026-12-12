use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use thiserror::Error;
use url::Url;

use crate::check::{Finding, Severity};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse config TOML: {0}")]
    Parse(#[from] toml::de::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleLevel {
    Off,
    Warn,
    Error,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub url: Option<Url>,
    #[serde(default)]
    pub only: Vec<String>,
    #[serde(default)]
    pub strict: bool,
    #[serde(default)]
    pub check_exposed: bool,
    #[serde(default)]
    pub extra_paths: Vec<String>,
    #[serde(default)]
    pub rules: BTreeMap<String, RuleLevel>,
}

impl Config {
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(input)?)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        Self::parse(&content)
    }
}

/// Applies `[rules]` severity overrides uniformly to a section's findings.
pub fn apply_rule_overrides(findings: &mut Vec<Finding>, rules: &BTreeMap<String, RuleLevel>) {
    if rules.is_empty() {
        return;
    }

    findings.retain_mut(|finding| {
        let Some(rule) = finding.rule.as_deref() else {
            return true;
        };
        match rules.get(rule).copied() {
            Some(RuleLevel::Off) => false,
            Some(RuleLevel::Warn) => {
                if finding.severity == Severity::Fail {
                    finding.severity = Severity::Warn;
                }
                true
            }
            Some(RuleLevel::Error) => {
                if finding.severity == Severity::Warn {
                    finding.severity = Severity::Fail;
                }
                true
            }
            None => true,
        }
    });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Config, RuleLevel, apply_rule_overrides};
    use crate::check::{Finding, Severity};

    #[test]
    fn parses_config_and_rejects_unknown_fields() {
        let input = r#"
url = "https://example.com/"
only = ["http", "seo", "security"]
strict = true
check_exposed = true
extra_paths = ["/backup.sql"]

[rules]
"security/csp" = "error"
"agent/llms-txt" = "off"
"mail/spf" = "warn"
"#;
        let cfg = Config::parse(input).expect("valid config");
        assert_eq!(
            cfg.url.as_ref().map(url::Url::as_str),
            Some("https://example.com/")
        );
        assert_eq!(cfg.only, vec!["http", "seo", "security"]);
        assert!(cfg.strict);
        assert!(cfg.check_exposed);
        assert_eq!(cfg.extra_paths, vec!["/backup.sql"]);
        assert_eq!(cfg.rules.get("security/csp"), Some(&RuleLevel::Error));
        assert_eq!(cfg.rules.get("agent/llms-txt"), Some(&RuleLevel::Off));
        assert_eq!(cfg.rules.get("mail/spf"), Some(&RuleLevel::Warn));

        assert!(Config::parse("unknown_field = true\n").is_err());
    }

    #[test]
    fn applies_rule_overrides_to_findings() {
        let mut findings = vec![
            Finding::warn("CSP", None).with_rule("security/csp"),
            Finding::warn("llms.txt", None).with_rule("agent/llms-txt"),
            Finding::fail("SPF", None).with_rule("mail/spf"),
            Finding::pass("HTTPS", None).with_rule("security/https"),
        ];
        let mut rules = BTreeMap::new();
        rules.insert("security/csp".to_owned(), RuleLevel::Error);
        rules.insert("agent/llms-txt".to_owned(), RuleLevel::Off);
        rules.insert("mail/spf".to_owned(), RuleLevel::Warn);
        rules.insert("security/https".to_owned(), RuleLevel::Error);

        apply_rule_overrides(&mut findings, &rules);

        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].severity, Severity::Fail);
        assert_eq!(findings[1].severity, Severity::Warn);
        assert_eq!(findings[2].severity, Severity::Pass);
    }
}
