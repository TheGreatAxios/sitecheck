use serde::Serialize;
use url::Url;

use crate::check::{CheckError, CheckReport, Finding, Severity, format_audit_findings_text};
use crate::checks::http::{extract_head, parse_html_attr};
use crate::snapshot::{PageSnapshot, SafeHttpClient, extract_open_tags, extract_tag_bodies};

const INLINE_DATA_IMAGE_WARN_BYTES: usize = 8 * 1024;
const INLINE_CODE_WARN_BYTES: usize = 64 * 1024;
const HERO_EAGER_IMAGE_ALLOWANCE: usize = 2;

#[derive(Debug, Clone, Serialize)]
pub struct AssetsReport {
    pub url: String,
    pub html_bytes: usize,
    pub image_count: usize,
    pub legacy_images: Vec<String>,
    pub missing_dimensions: usize,
    pub missing_lazy: usize,
    pub large_inline_images: usize,
    pub render_blocking_scripts: Vec<String>,
    pub stylesheet_count: usize,
    pub font_preloads: usize,
    pub inline_style_bytes: usize,
    pub inline_script_bytes: usize,
    pub passed: bool,
    pub findings: Vec<Finding>,
}

impl AssetsReport {
    #[must_use]
    pub fn to_check_report(&self) -> CheckReport {
        CheckReport::new("assets", self.findings.clone())
    }
}

fn is_legacy_image_url(src: &str) -> bool {
    let path = src.split(['?', '#']).next().unwrap_or(src);
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "png" | "jpg" | "jpeg" | "bmp" | "gif"
        )
    })
}

fn has_attr_flag(tag: &str, name: &str) -> bool {
    if parse_html_attr(tag, name).is_some() {
        return true;
    }
    let lower = tag.to_ascii_lowercase();
    lower
        .split(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '/')
        .any(|tok| tok == name)
}

#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_assets(snapshot: &PageSnapshot) -> AssetsReport {
    let html = &snapshot.body;
    let html_bytes = html.len();
    let head = extract_head(html).unwrap_or("");
    let mut findings = Vec::new();

    let img_tags = extract_open_tags(html, "img");
    let image_count = img_tags.len();
    let mut legacy_images = Vec::new();
    let mut missing_dimensions = 0usize;
    let mut missing_lazy = 0usize;
    let mut large_inline_images = 0usize;

    for (idx, tag) in img_tags.iter().enumerate() {
        let src = parse_html_attr(tag, "src").unwrap_or_default();
        if src.starts_with("data:image/") {
            if src.len() > INLINE_DATA_IMAGE_WARN_BYTES {
                large_inline_images += 1;
            }
        } else if !src.is_empty() && is_legacy_image_url(&src) {
            legacy_images.push(src);
        }

        let has_w = parse_html_attr(tag, "width").is_some_and(|v| !v.trim().is_empty());
        let has_h = parse_html_attr(tag, "height").is_some_and(|v| !v.trim().is_empty());
        if !has_w || !has_h {
            missing_dimensions += 1;
        }

        if idx >= HERO_EAGER_IMAGE_ALLOWANCE {
            let is_lazy = parse_html_attr(tag, "loading")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("lazy"));
            if !is_lazy {
                missing_lazy += 1;
            }
        }
    }

    if legacy_images.is_empty() {
        findings.push(
            Finding::pass(
                "Image formats",
                Some(format!(
                    "{image_count} image(s), no unoptimized legacy raster sources"
                )),
            )
            .with_rule("assets/image-format"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Legacy image formats",
                Some(format!(
                    "{} image(s) use PNG/JPG/GIF instead of WebP/AVIF",
                    legacy_images.len()
                )),
            )
            .with_rule("assets/image-format")
            .with_items(legacy_images.iter().take(5).cloned().collect()),
        );
    }

    if missing_dimensions == 0 {
        findings.push(
            Finding::pass(
                "Image dimensions",
                Some("all images set width and height".to_owned()),
            )
            .with_rule("assets/image-dimensions"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Missing image dimensions",
                Some(format!(
                    "{missing_dimensions} of {image_count} image(s) lack width/height (CLS risk)"
                )),
            )
            .with_rule("assets/image-dimensions"),
        );
    }

    if missing_lazy > 0 {
        findings.push(
            Finding::warn(
                "Lazy loading",
                Some(format!(
                    "{missing_lazy} below-the-fold image(s) missing loading=\"lazy\""
                )),
            )
            .with_rule("assets/image-lazy"),
        );
    }

    if large_inline_images > 0 {
        findings.push(
            Finding::warn(
                "Inline data URI images",
                Some(format!(
                    "{large_inline_images} inline data:image URI(s) exceed {} KiB",
                    INLINE_DATA_IMAGE_WARN_BYTES / 1024
                )),
            )
            .with_rule("assets/inline-images"),
        );
    }

    let head_scripts = extract_open_tags(head, "script");
    let mut render_blocking_scripts = Vec::new();
    for tag in head_scripts {
        let Some(src) = parse_html_attr(tag, "src") else {
            continue;
        };
        let is_async = has_attr_flag(tag, "async");
        let is_defer = has_attr_flag(tag, "defer");
        let is_module =
            parse_html_attr(tag, "type").is_some_and(|t| t.trim().eq_ignore_ascii_case("module"));
        if !is_async && !is_defer && !is_module {
            render_blocking_scripts.push(src);
        }
    }

    if render_blocking_scripts.is_empty() {
        findings.push(
            Finding::pass("Render-blocking scripts", Some("none in <head>".to_owned()))
                .with_rule("assets/blocking-scripts"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Render-blocking scripts",
                Some(format!(
                    "{} script(s) in <head> lack async/defer/module",
                    render_blocking_scripts.len()
                )),
            )
            .with_rule("assets/blocking-scripts")
            .with_items(render_blocking_scripts.iter().take(5).cloned().collect()),
        );
    }

    let link_tags = extract_open_tags(html, "link");
    let mut stylesheet_count = 0usize;
    let mut font_preloads = 0usize;
    let mut has_google_fonts = false;
    let mut google_fonts_missing_swap = false;

    for tag in link_tags {
        let rel = parse_html_attr(tag, "rel")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let href = parse_html_attr(tag, "href").unwrap_or_default();
        if rel.split_whitespace().any(|r| r == "stylesheet") {
            stylesheet_count += 1;
            if href.contains("fonts.googleapis.com") {
                has_google_fonts = true;
                if !href.contains("display=swap") && !href.contains("display=optional") {
                    google_fonts_missing_swap = true;
                }
            }
        }
        if rel.split_whitespace().any(|r| r == "preload")
            && parse_html_attr(tag, "as").is_some_and(|a| a.trim().eq_ignore_ascii_case("font"))
        {
            font_preloads += 1;
        }
    }

    if stylesheet_count > 6 {
        findings.push(
            Finding::warn(
                "Stylesheet count",
                Some(format!(
                    "{stylesheet_count} linked stylesheets may delay first render"
                )),
            )
            .with_rule("assets/stylesheets"),
        );
    }

    if google_fonts_missing_swap {
        findings.push(
            Finding::warn(
                "Webfont display swap",
                Some("Google Fonts stylesheet missing display=swap".to_owned()),
            )
            .with_rule("assets/font-display"),
        );
    } else if has_google_fonts || font_preloads > 0 {
        findings.push(
            Finding::pass(
                "Font loading",
                Some(format!("{font_preloads} font preload(s)")),
            )
            .with_rule("assets/font-preload"),
        );
    }

    let inline_style_bytes: usize = extract_tag_bodies(html, "style")
        .iter()
        .map(|(_, body)| body.len())
        .sum();
    let inline_script_bytes: usize = extract_tag_bodies(html, "script")
        .iter()
        .filter(|(open, _)| {
            parse_html_attr(open, "src").is_none()
                && !parse_html_attr(open, "type")
                    .is_some_and(|t| t.to_ascii_lowercase().contains("ld+json"))
        })
        .map(|(_, body)| body.len())
        .sum();

    if inline_style_bytes + inline_script_bytes > INLINE_CODE_WARN_BYTES {
        findings.push(
            Finding::warn(
                "Inline script and style bloat",
                Some(format!(
                    "{} bytes inline CSS + {} bytes inline JS exceeds {} KiB",
                    inline_style_bytes,
                    inline_script_bytes,
                    INLINE_CODE_WARN_BYTES / 1024
                )),
            )
            .with_rule("assets/inline-bloat"),
        );
    } else {
        findings.push(
            Finding::pass(
                "Inline payload",
                Some(format!(
                    "{inline_style_bytes} B CSS, {inline_script_bytes} B JS"
                )),
            )
            .with_rule("assets/inline-bloat"),
        );
    }

    let passed = !findings.iter().any(|f| f.severity == Severity::Fail);

    AssetsReport {
        url: snapshot.final_url.to_string(),
        html_bytes,
        image_count,
        legacy_images,
        missing_dimensions,
        missing_lazy,
        large_inline_images,
        render_blocking_scripts,
        stylesheet_count,
        font_preloads,
        inline_style_bytes,
        inline_script_bytes,
        passed,
        findings,
    }
}

pub async fn run_assets(url: &Url) -> Result<AssetsReport, CheckError> {
    let client = SafeHttpClient::default();
    let snapshot = client.fetch_page(url).await?;
    Ok(analyze_assets(&snapshot))
}

#[must_use]
pub fn format_assets_text(report: &AssetsReport) -> String {
    format_audit_findings_text(
        &format!("sitecheck assets {}", report.url),
        &report.findings,
    )
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::analyze_assets;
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
            elapsed_ms: 10,
        }
    }

    #[test]
    fn passes_optimized_assets_snapshot() {
        let html = r#"<!doctype html><html><head>
            <script src="/app.js" defer></script>
            <link rel="preload" as="font" href="/font.woff2" crossorigin>
        </head><body>
            <img src="/hero.avif" width="1200" height="600" alt="Hero">
            <img src="/card1.webp" width="400" height="300" alt="Card 1">
            <img src="/card2.webp" width="400" height="300" loading="lazy" alt="Card 2">
        </body></html>"#;
        let report = analyze_assets(&snapshot_with_html(html));
        assert!(report.passed);
        assert_eq!(report.legacy_images.len(), 0);
        assert_eq!(report.missing_dimensions, 0);
        assert_eq!(report.missing_lazy, 0);
        assert_eq!(report.render_blocking_scripts.len(), 0);
        assert_eq!(report.font_preloads, 1);
    }

    #[test]
    fn flags_blocking_scripts_legacy_images_and_missing_lazy() {
        let html = r#"<!doctype html><html><head>
            <script src="/blocking.js"></script>
            <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
        </head><body>
            <img src="/a.png">
            <img src="/b.jpg">
            <img src="/c.png">
        </body></html>"#;
        let report = analyze_assets(&snapshot_with_html(html));
        assert_eq!(report.legacy_images.len(), 3);
        assert_eq!(report.missing_dimensions, 3);
        assert_eq!(report.missing_lazy, 1);
        assert_eq!(report.render_blocking_scripts, vec!["/blocking.js"]);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule.as_deref() == Some("assets/font-display")
                    && f.severity == Severity::Warn)
        );
    }
}
