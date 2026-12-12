use std::fmt::Write as _;

use serde::Serialize;
use thiserror::Error;
use url::Url;

/// Default response body cap for HTML documents, sitemaps, and manifests (10 MiB).
pub const MAX_HTML_BODY_BYTES: usize = 10 * 1024 * 1024;
/// Default response body cap for small text files such as `robots.txt` and `llms.txt` (2 MiB).
pub const MAX_TEXT_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Returns `true` when `target` shares the same scheme, host, and port as `base`.
#[must_use]
pub fn is_same_origin(base: &Url, target: &Url) -> bool {
    base.scheme().eq_ignore_ascii_case(target.scheme())
        && base.host_str().is_some()
        && base.host_str() == target.host_str()
        && base.port_or_known_default() == target.port_or_known_default()
}

/// Reads a response body as UTF-8 text up to `max_bytes`, failing if the body exceeds the cap.
pub async fn read_body_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, CheckError> {
    if let Some(content_len) = resp.content_length()
        && u64::try_from(max_bytes).is_ok_and(|cap| content_len > cap)
    {
        return Err(CheckError::Other(format!(
            "response body ({content_len} bytes) exceeds {max_bytes}-byte limit"
        )));
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(CheckError::Other(format!(
                "response body exceeds {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Pass,
    Warn,
    Fail,
}

impl Severity {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<String>,
}

impl Finding {
    #[must_use]
    pub fn pass(title: impl Into<String>, detail: Option<String>) -> Self {
        Self {
            severity: Severity::Pass,
            rule: None,
            title: title.into(),
            detail,
            items: Vec::new(),
        }
    }

    #[must_use]
    pub fn warn(title: impl Into<String>, detail: Option<String>) -> Self {
        Self {
            severity: Severity::Warn,
            rule: None,
            title: title.into(),
            detail,
            items: Vec::new(),
        }
    }

    #[must_use]
    pub fn fail(title: impl Into<String>, detail: Option<String>) -> Self {
        Self {
            severity: Severity::Fail,
            rule: None,
            title: title.into(),
            detail,
            items: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_rule(mut self, rule: impl Into<String>) -> Self {
        self.rule = Some(rule.into());
        self
    }

    #[must_use]
    pub fn with_items(mut self, items: Vec<String>) -> Self {
        self.items = items;
        self
    }
}

/// Writes formatted finding lines (including nested items) into `out`.
pub fn write_findings_text(out: &mut String, findings: &[Finding]) {
    for finding in findings {
        match (&finding.rule, &finding.detail) {
            (Some(rule), Some(detail)) => {
                let _ = writeln!(
                    out,
                    "  [{}] {rule} - {}: {detail}",
                    finding.severity.tag(),
                    finding.title
                );
            }
            (Some(rule), None) => {
                let _ = writeln!(
                    out,
                    "  [{}] {rule} - {}",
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
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub name: String,
    pub findings: Vec<Finding>,
}

impl CheckReport {
    #[must_use]
    pub fn new(name: impl Into<String>, findings: Vec<Finding>) -> Self {
        Self {
            name: name.into(),
            findings,
        }
    }

    #[must_use]
    pub fn status(&self) -> Severity {
        if self.findings.iter().any(|f| f.severity == Severity::Fail) {
            Severity::Fail
        } else if self.findings.iter().any(|f| f.severity == Severity::Warn) {
            Severity::Warn
        } else {
            Severity::Pass
        }
    }
}

#[derive(Debug, Error)]
pub enum CheckError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("URL parse error: {0}")]
    Url(#[from] url::ParseError),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("{0}")]
    Other(String),
}
