use std::sync::LazyLock;

use scraper::Selector;

use crate::check::{CheckReport, Finding};
use crate::snapshot::{SiteSnapshot, must_selector};

const INLINE_DATA_IMAGE_WARN_BYTES: usize = 8 * 1024;
const INLINE_CODE_WARN_BYTES: usize = 64 * 1024;
const HERO_EAGER_IMAGE_ALLOWANCE: usize = 2;

static SEL_IMG: LazyLock<Selector> = LazyLock::new(|| must_selector("img"));
static SEL_HEAD_SCRIPT: LazyLock<Selector> = LazyLock::new(|| must_selector("head script[src]"));
static SEL_LINK: LazyLock<Selector> = LazyLock::new(|| must_selector("link[rel]"));
static SEL_STYLE: LazyLock<Selector> = LazyLock::new(|| must_selector("style"));
static SEL_SCRIPT: LazyLock<Selector> = LazyLock::new(|| must_selector("script"));

fn is_legacy_image_url(src: &str) -> bool {
    let path = src.split(['?', '#']).next().unwrap_or(src);
    path.rsplit_once('.').is_some_and(|(_, ext)| {
        matches!(
            ext.to_ascii_lowercase().as_str(),
            "png" | "jpg" | "jpeg" | "bmp" | "gif"
        )
    })
}

/// Audits images, lazy loading, render-blocking scripts, fonts, and inline CSS/JS bloat.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_assets(snapshot: &SiteSnapshot) -> CheckReport {
    let mut findings = Vec::new();
    let mut image_count = 0usize;
    let mut legacy_images = Vec::new();
    let mut missing_dimensions = 0usize;
    let mut missing_lazy = 0usize;
    let mut large_inline_images = 0usize;

    for (idx, el) in snapshot.html.select(&SEL_IMG).enumerate() {
        image_count += 1;
        let attrs = el.value();
        let src = attrs.attr("src").unwrap_or("");
        if src.starts_with("data:image/") {
            if src.len() > INLINE_DATA_IMAGE_WARN_BYTES {
                large_inline_images += 1;
            }
        } else if !src.is_empty() && is_legacy_image_url(src) {
            legacy_images.push(src.to_owned());
        }

        let has_w = attrs.attr("width").is_some_and(|v| !v.trim().is_empty());
        let has_h = attrs.attr("height").is_some_and(|v| !v.trim().is_empty());
        if !has_w || !has_h {
            missing_dimensions += 1;
        }

        if idx >= HERO_EAGER_IMAGE_ALLOWANCE {
            let is_lazy = attrs
                .attr("loading")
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

    let mut render_blocking_scripts = Vec::new();
    for el in snapshot.html.select(&SEL_HEAD_SCRIPT) {
        let attrs = el.value();
        let Some(src) = attrs.attr("src") else {
            continue;
        };
        let is_async = attrs.attr("async").is_some();
        let is_defer = attrs.attr("defer").is_some();
        let is_module = attrs
            .attr("type")
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("module"));
        if !is_async && !is_defer && !is_module {
            render_blocking_scripts.push(src.to_owned());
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

    let mut stylesheet_count = 0usize;
    let mut font_preloads = 0usize;
    let mut has_google_fonts = false;
    let mut google_fonts_missing_swap = false;

    for el in snapshot.html.select(&SEL_LINK) {
        let attrs = el.value();
        let rel = attrs.attr("rel").unwrap_or("").to_ascii_lowercase();
        let href = attrs.attr("href").unwrap_or("");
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
            && attrs
                .attr("as")
                .is_some_and(|a| a.trim().eq_ignore_ascii_case("font"))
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

    let inline_style_bytes: usize = snapshot
        .html
        .select(&SEL_STYLE)
        .map(|el| el.text().map(str::len).sum::<usize>())
        .sum();
    let inline_script_bytes: usize = snapshot
        .html
        .select(&SEL_SCRIPT)
        .filter(|el| {
            let attrs = el.value();
            attrs.attr("src").is_none()
                && !attrs
                    .attr("type")
                    .is_some_and(|t| t.to_ascii_lowercase().contains("ld+json"))
        })
        .map(|el| el.text().map(str::len).sum::<usize>())
        .sum();

    if inline_style_bytes + inline_script_bytes > INLINE_CODE_WARN_BYTES {
        findings.push(
            Finding::warn(
                "Inline script and style bloat",
                Some(format!(
                    "{inline_style_bytes} B CSS + {inline_script_bytes} B JS exceeds {} KiB",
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

    CheckReport::new("assets", findings)
}
