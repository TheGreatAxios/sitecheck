use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use scraper::Selector;

use crate::check::{CheckReport, Finding, MAX_TEXT_BODY_BYTES, is_same_origin};
use crate::snapshot::{SafeHttpClient, SiteSnapshot, must_selector};

const MAX_EXTERNAL_STYLESHEETS: usize = 5;
const MAX_PALETTE_COLORS_WITHOUT_TOKENS: usize = 30;
const MAX_FONT_FAMILIES: usize = 4;
const MAX_IMPORTANT_COUNT: usize = 15;
const MAX_INLINE_STYLE_ATTRS: usize = 25;

static SEL_LINK: LazyLock<Selector> = LazyLock::new(|| must_selector("link[rel]"));
static SEL_STYLE: LazyLock<Selector> = LazyLock::new(|| must_selector("style"));
static SEL_INLINE_STYLE: LazyLock<Selector> = LazyLock::new(|| must_selector("[style]"));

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
            if matches!(end - start, 3 | 4 | 6 | 8) {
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
    const GENERIC: &[&str] = &[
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
                if !name.is_empty() && !GENERIC.contains(&lower.as_str()) {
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

/// Fetches up to `MAX_EXTERNAL_STYLESHEETS` same-origin stylesheets linked in `snapshot`.
pub async fn fetch_same_origin_stylesheets(
    client: &SafeHttpClient,
    snapshot: &SiteSnapshot,
) -> Vec<(String, String)> {
    let mut results = Vec::new();
    for el in snapshot.html.select(&SEL_LINK) {
        if results.len() >= MAX_EXTERNAL_STYLESHEETS {
            break;
        }
        let attrs = el.value();
        let is_stylesheet = attrs.attr("rel").is_some_and(|rel| {
            rel.split_whitespace()
                .any(|tok| tok.eq_ignore_ascii_case("stylesheet"))
        });
        if !is_stylesheet {
            continue;
        }
        let Some(href) = attrs.attr("href") else {
            continue;
        };
        let Ok(target) = snapshot.final_url.join(href) else {
            continue;
        };
        if !is_same_origin(&snapshot.final_url, &target) {
            continue;
        }
        if let Ok(fetched) = client.fetch_text(&target, MAX_TEXT_BODY_BYTES).await
            && (200..300).contains(&fetched.status)
        {
            results.push((target.to_string(), fetched.body));
        }
    }
    results
}

/// Audits viewport meta, CSS design tokens, color palette, typography, and stylesheet hygiene.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_theme(snapshot: &SiteSnapshot, external_css: &[(String, String)]) -> CheckReport {
    let mut findings = Vec::new();
    let meta = snapshot.meta_tags();

    match meta.get("viewport").map(String::as_str) {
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

    let inline_styles: Vec<String> = snapshot
        .html
        .select(&SEL_STYLE)
        .map(|el| el.text().collect::<String>())
        .collect();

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
    let inline_style_attrs = snapshot.html.select(&SEL_INLINE_STYLE).count();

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
                "Design tokens & palette",
                Some(format!(
                    "{custom_property_count} CSS variable(s), {unique_colors} unique color(s)"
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
                    "{} distinct font families (prefer <= {MAX_FONT_FAMILIES})",
                    font_families.len()
                )),
            )
            .with_rule("theme/typography")
            .with_items(font_families),
        );
    } else {
        let detail = if font_families.is_empty() {
            "system font stack".to_owned()
        } else {
            font_families.join(", ")
        };
        findings.push(Finding::pass("Typography", Some(detail)).with_rule("theme/typography"));
    }

    if important_count > MAX_IMPORTANT_COUNT {
        findings.push(
            Finding::warn(
                "CSS !important overuse",
                Some(format!(
                    "{important_count} !important declarations (prefer <= {MAX_IMPORTANT_COUNT})"
                )),
            )
            .with_rule("theme/important"),
        );
    }

    if duplicate_selectors > 10 {
        findings.push(
            Finding::warn(
                "Duplicate CSS selectors",
                Some(format!(
                    "{duplicate_selectors} repeated top-level selectors"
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
                    "{inline_style_attrs} elements use inline style=\"...\""
                )),
            )
            .with_rule("theme/inline-styles"),
        );
    }

    CheckReport::new("theme", findings)
}
