use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use url::Url;

use crate::check::{
    CheckError, CheckReport, Finding, MAX_TEXT_BODY_BYTES, Severity, format_audit_findings_text,
    is_same_origin,
};
use crate::checks::http::parse_html_attr;
use crate::snapshot::{PageSnapshot, SafeHttpClient, extract_open_tags, extract_tag_bodies};

const MAX_EXTERNAL_STYLESHEETS: usize = 5;
const MAX_PALETTE_COLORS_WITHOUT_TOKENS: usize = 30;
const MAX_FONT_FAMILIES: usize = 4;
const MAX_IMPORTANT_COUNT: usize = 15;
const MAX_INLINE_STYLE_ATTRS: usize = 25;

#[derive(Debug, Clone, Serialize)]
pub struct ThemeReport {
    pub url: String,
    pub viewport: Option<String>,
    pub stylesheets_analyzed: usize,
    pub total_css_bytes: usize,
    pub unique_colors: usize,
    pub custom_property_count: usize,
    pub font_families: Vec<String>,
    pub important_count: usize,
    pub duplicate_selectors: usize,
    pub inline_style_attrs: usize,
    pub passed: bool,
    pub findings: Vec<Finding>,
}

impl ThemeReport {
    #[must_use]
    pub fn to_check_report(&self) -> CheckReport {
        CheckReport::new("theme", self.findings.clone())
    }
}

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn extract_hex_colors(css: &str, colors: &mut BTreeSet<String>) {
    let bytes = css.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'#' {
            let start = idx + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            let len = end - start;
            if matches!(len, 3 | 4 | 6 | 8) {
                let prev_ok = idx == 0
                    || !bytes[idx - 1].is_ascii_alphanumeric()
                        && bytes[idx - 1] != b'-'
                        && bytes[idx - 1] != b'_';
                let next_ok = end == bytes.len()
                    || !bytes[end].is_ascii_alphanumeric()
                        && bytes[end] != b'-'
                        && bytes[end] != b'_';
                if prev_ok && next_ok {
                    colors.insert(css[idx..end].to_ascii_lowercase());
                }
            }
            idx = end;
        } else {
            idx += 1;
        }
    }
}

fn extract_fn_colors(css: &str, prefix: &str, colors: &mut BTreeSet<String>) {
    let lower = css.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(prefix) {
        let start = cursor + rel;
        let after = start + prefix.len();
        if let Some(close_rel) = lower[after..].find(')') {
            let end = after + close_rel + 1;
            let token = lower[start..end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join("");
            colors.insert(token);
            cursor = end;
        } else {
            break;
        }
    }
}

fn extract_custom_properties(css: &str, props: &mut BTreeSet<String>) {
    for decl in css.split([';', '{', '}']) {
        let trimmed = decl.trim();
        if trimmed.starts_with("--")
            && let Some((name, _)) = trimmed.split_once(':')
        {
            let clean = name.trim();
            if clean.len() > 2 {
                props.insert(clean.to_owned());
            }
        }
    }
}

fn extract_font_families(css: &str, fonts: &mut BTreeSet<String>) {
    let generic = [
        "serif",
        "sans-serif",
        "monospace",
        "cursive",
        "fantasy",
        "system-ui",
        "ui-sans-serif",
        "ui-serif",
        "ui-monospace",
        "inherit",
        "initial",
        "unset",
        "-apple-system",
        "blinkmacsystemfont",
    ];
    for decl in css.split([';', '{', '}']) {
        if let Some((prop, val)) = decl.split_once(':')
            && prop.trim().eq_ignore_ascii_case("font-family")
        {
            let clean_val = val.split("!important").next().unwrap_or(val).trim();
            if clean_val.starts_with("var(") {
                continue;
            }
            if let Some(primary) = clean_val.split(',').next() {
                let name = primary.trim().trim_matches(['"', '\'']).trim();
                let lower = name.to_ascii_lowercase();
                if !name.is_empty() && !generic.contains(&lower.as_str()) {
                    fonts.insert(name.to_owned());
                }
            }
        }
    }
}

fn count_duplicate_selectors(css: &str) -> usize {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut depth = 0usize;
    let mut buf = String::new();

    for ch in css.chars() {
        match ch {
            '{' => {
                if depth == 0 {
                    let selector = buf.split_whitespace().collect::<Vec<_>>().join(" ");
                    if !selector.is_empty() && !selector.starts_with('@') {
                        *counts.entry(selector).or_insert(0) += 1;
                    }
                }
                buf.clear();
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                buf.clear();
            }
            _ => {
                if depth == 0 {
                    buf.push(ch);
                }
            }
        }
    }

    counts.values().filter(|&&c| c > 1).count()
}

fn extract_viewport(html: &str) -> Option<String> {
    for tag in extract_open_tags(html, "meta") {
        if parse_html_attr(tag, "name").is_some_and(|n| n.eq_ignore_ascii_case("viewport")) {
            return parse_html_attr(tag, "content");
        }
    }
    None
}

fn count_inline_style_attrs(html: &str) -> usize {
    let lower = html.to_ascii_lowercase();
    let mut count = 0usize;
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(" style=") {
        count += 1;
        cursor += rel + 7;
    }
    count
}

#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_theme(snapshot: &PageSnapshot, external_css: &[(String, String)]) -> ThemeReport {
    let mut findings = Vec::new();
    let viewport = extract_viewport(&snapshot.body);

    match viewport.as_deref() {
        Some(vp) => {
            let lower = vp.to_ascii_lowercase();
            let blocks_zoom = lower.contains("user-scalable=no")
                || lower.contains("user-scalable=0")
                || lower.contains("maximum-scale=1");
            if !lower.contains("width=device-width") {
                findings.push(
                    Finding::warn(
                        "Viewport meta",
                        Some(format!("missing width=device-width ({vp})")),
                    )
                    .with_rule("theme/viewport"),
                );
            } else if blocks_zoom {
                findings.push(
                    Finding::warn(
                        "Viewport zoom restriction",
                        Some(format!("disables user zoom ({vp})")),
                    )
                    .with_rule("theme/viewport-zoom"),
                );
            } else {
                findings.push(
                    Finding::pass("Viewport meta", Some(vp.to_owned())).with_rule("theme/viewport"),
                );
            }
        }
        None => findings.push(
            Finding::warn(
                "Viewport meta",
                Some("missing <meta name=\"viewport\">".to_owned()),
            )
            .with_rule("theme/viewport"),
        ),
    }

    let inline_styles: Vec<String> = extract_tag_bodies(&snapshot.body, "style")
        .into_iter()
        .map(|(_, body)| body)
        .collect();
    let stylesheets_analyzed = inline_styles.len() + external_css.len();

    let mut total_css_bytes = 0usize;
    let mut colors = BTreeSet::new();
    let mut custom_props = BTreeSet::new();
    let mut fonts = BTreeSet::new();
    let mut important_count = 0usize;
    let mut duplicate_selectors = 0usize;

    for css in inline_styles
        .iter()
        .map(String::as_str)
        .chain(external_css.iter().map(|(_, c)| c.as_str()))
    {
        total_css_bytes += css.len();
        let cleaned = strip_css_comments(css);
        extract_hex_colors(&cleaned, &mut colors);
        extract_fn_colors(&cleaned, "rgb(", &mut colors);
        extract_fn_colors(&cleaned, "rgba(", &mut colors);
        extract_fn_colors(&cleaned, "hsl(", &mut colors);
        extract_fn_colors(&cleaned, "hsla(", &mut colors);
        extract_custom_properties(&cleaned, &mut custom_props);
        extract_font_families(&cleaned, &mut fonts);
        important_count += cleaned.to_ascii_lowercase().matches("!important").count();
        duplicate_selectors += count_duplicate_selectors(&cleaned);
    }

    let unique_colors = colors.len();
    let custom_property_count = custom_props.len();
    let font_families: Vec<String> = fonts.into_iter().collect();
    let inline_style_attrs = count_inline_style_attrs(&snapshot.body);

    if unique_colors > MAX_PALETTE_COLORS_WITHOUT_TOKENS && custom_property_count == 0 {
        findings.push(
            Finding::warn(
                "Color palette sprawl",
                Some(format!(
                    "{unique_colors} unique colors with zero CSS custom properties"
                )),
            )
            .with_rule("theme/palette"),
        );
    } else {
        findings.push(
            Finding::pass(
                "Color palette",
                Some(format!(
                    "{unique_colors} unique color(s), {custom_property_count} custom properties"
                )),
            )
            .with_rule("theme/palette"),
        );
    }

    if font_families.len() > MAX_FONT_FAMILIES {
        findings.push(
            Finding::warn(
                "Font family sprawl",
                Some(format!(
                    "{} distinct font families exceed recommended max of {MAX_FONT_FAMILIES}",
                    font_families.len()
                )),
            )
            .with_rule("theme/fonts")
            .with_items(font_families.clone()),
        );
    } else {
        findings.push(
            Finding::pass(
                "Typography",
                Some(format!("{} font family(s)", font_families.len())),
            )
            .with_rule("theme/fonts"),
        );
    }

    if important_count > MAX_IMPORTANT_COUNT {
        findings.push(
            Finding::warn(
                "!important overuse",
                Some(format!(
                    "{important_count} !important declarations exceed threshold of {MAX_IMPORTANT_COUNT}"
                )),
            )
            .with_rule("theme/important"),
        );
    } else {
        findings.push(
            Finding::pass(
                "!important usage",
                Some(format!("{important_count} occurrence(s)")),
            )
            .with_rule("theme/important"),
        );
    }

    if duplicate_selectors > 10 {
        findings.push(
            Finding::warn(
                "Duplicate CSS selectors",
                Some(format!(
                    "{duplicate_selectors} selector(s) defined multiple times"
                )),
            )
            .with_rule("theme/duplicate-selectors"),
        );
    }

    if inline_style_attrs > MAX_INLINE_STYLE_ATTRS {
        findings.push(
            Finding::warn(
                "Inline style attributes",
                Some(format!(
                    "{inline_style_attrs} inline style= attributes exceed threshold of {MAX_INLINE_STYLE_ATTRS}"
                )),
            )
            .with_rule("theme/inline-styles"),
        );
    }

    let passed = !findings.iter().any(|f| f.severity == Severity::Fail);

    ThemeReport {
        url: snapshot.final_url.to_string(),
        viewport,
        stylesheets_analyzed,
        total_css_bytes,
        unique_colors,
        custom_property_count,
        font_families,
        important_count,
        duplicate_selectors,
        inline_style_attrs,
        passed,
        findings,
    }
}

pub async fn fetch_same_origin_stylesheets(
    client: &SafeHttpClient,
    snapshot: &PageSnapshot,
) -> Vec<(String, String)> {
    let mut urls = Vec::new();
    let mut seen = BTreeSet::new();

    for tag in extract_open_tags(&snapshot.body, "link") {
        let rel = parse_html_attr(tag, "rel")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !rel.split_whitespace().any(|r| r == "stylesheet") {
            continue;
        }
        let Some(href) = parse_html_attr(tag, "href") else {
            continue;
        };
        if let Ok(resolved) = snapshot.final_url.join(&href)
            && is_same_origin(&snapshot.final_url, &resolved)
            && seen.insert(resolved.to_string())
        {
            urls.push(resolved);
            if urls.len() >= MAX_EXTERNAL_STYLESHEETS {
                break;
            }
        }
    }

    let mut fetched = Vec::new();
    for css_url in urls {
        if let Ok(resp) = client.fetch_text(&css_url, MAX_TEXT_BODY_BYTES).await
            && (200..300).contains(&resp.status)
        {
            fetched.push((css_url.to_string(), resp.body));
        }
    }
    fetched
}

pub async fn run_theme(url: &Url) -> Result<ThemeReport, CheckError> {
    let client = SafeHttpClient::default();
    let snapshot = client.fetch_page(url).await?;
    let external = fetch_same_origin_stylesheets(&client, &snapshot).await;
    Ok(analyze_theme(&snapshot, &external))
}

#[must_use]
pub fn format_theme_text(report: &ThemeReport) -> String {
    format_audit_findings_text(&format!("sitecheck theme {}", report.url), &report.findings)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use url::Url;

    use super::analyze_theme;
    use crate::check::Severity;
    use crate::snapshot::PageSnapshot;

    fn snapshot_with_html(html: &str) -> PageSnapshot {
        let url = Url::parse("https://example.com/").expect("valid url");
        PageSnapshot {
            requested_url: url.clone(),
            final_url: url,
            status: 200,
            redirect_chain: Vec::new(),
            headers: Vec::new(),
            body: html.to_owned(),
            elapsed_ms: 9,
        }
    }

    #[test]
    fn passes_clean_tokenized_theme() {
        let html = r#"<!doctype html><html><head>
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <style>:root { --bg: #ffffff; --fg: #111111; } body { font-family: "Inter", sans-serif; color: var(--fg); }</style>
        </head><body><main>Hello</main></body></html>"#;
        let report = analyze_theme(&snapshot_with_html(html), &[]);
        assert!(report.passed);
        assert_eq!(report.custom_property_count, 2);
        assert_eq!(report.unique_colors, 2);
        assert_eq!(report.font_families, vec!["Inter"]);
        assert_eq!(report.important_count, 0);
        assert!(report.findings.iter().all(|f| f.severity == Severity::Pass));
    }

    #[test]
    fn flags_zoom_lock_important_abuse_and_font_sprawl() {
        let html = r#"<!doctype html><html><head>
            <meta name="viewport" content="width=device-width, initial-scale=1, user-scalable=no">
        </head><body></body></html>"#;
        let mut css = String::from(
            ".a{font-family:'F1';}.b{font-family:'F2';}.c{font-family:'F3';}.d{font-family:'F4';}.e{font-family:'F5';}",
        );
        for i in 0..16 {
            let _ = write!(css, ".x{i}{{color:#111 !important;}}");
        }
        let report = analyze_theme(
            &snapshot_with_html(html),
            &[("https://example.com/app.css".to_owned(), css)],
        );
        assert_eq!(report.font_families.len(), 5);
        assert_eq!(report.important_count, 16);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("theme/viewport-zoom")
                    && f.severity == Severity::Warn)
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("theme/important")
                    && f.severity == Severity::Warn)
        );
    }
}
