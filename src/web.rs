use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use clearway::{AuditOptions, Impact, audit_html};
use scraper::Selector;
use serde_json::Value;
use url::Url;

use crate::agent::RobotsPolicy;
use crate::check::{CheckReport, Finding};
use crate::snapshot::{SiteSnapshot, must_selector};

const HTML_WARN_BYTES: usize = 256 * 1024;
const HTML_FAIL_BYTES: usize = 2 * 1024 * 1024;
const ROBOTS_MAX_BYTES: usize = 500 * 1024;

static SEL_LINK: LazyLock<Selector> = LazyLock::new(|| must_selector("link[rel]"));

/// Evaluates HTTP status, HTML size, redirects, `robots.txt`, and `sitemap.xml` from one snapshot.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_http(
    snapshot: &SiteSnapshot,
    robots_txt: Option<&str>,
    sitemap_xml: Option<&str>,
) -> CheckReport {
    let mut findings = Vec::new();

    if (200..300).contains(&snapshot.status) {
        findings.push(
            Finding::pass(
                "HTTP status",
                Some(format!(
                    "HTTP {} ({} ms)",
                    snapshot.status, snapshot.elapsed_ms
                )),
            )
            .with_rule("http/homepage-status"),
        );
    } else {
        findings.push(
            Finding::fail("HTTP status", Some(format!("HTTP {}", snapshot.status)))
                .with_rule("http/homepage-status"),
        );
    }

    let html_bytes = snapshot.body.len();
    let size_kib = html_bytes / 1024;
    if html_bytes > HTML_FAIL_BYTES {
        findings.push(
            Finding::fail("HTML size", Some(format!("{size_kib} KiB exceeds 2 MiB")))
                .with_rule("http/html-size"),
        );
    } else if html_bytes > HTML_WARN_BYTES {
        findings.push(
            Finding::warn("HTML size", Some(format!("{size_kib} KiB exceeds 256 KiB")))
                .with_rule("http/html-size"),
        );
    } else {
        findings.push(
            Finding::pass("HTML size", Some(format!("{size_kib} KiB"))).with_rule("http/html-size"),
        );
    }

    if snapshot.redirect_chain.len() > 2 {
        findings.push(
            Finding::warn(
                "Redirect chain",
                Some(format!("{} redirect hops", snapshot.redirect_chain.len())),
            )
            .with_rule("http/redirect-chain"),
        );
    }

    match robots_txt {
        Some(body) => {
            if body.len() > ROBOTS_MAX_BYTES {
                findings.push(
                    Finding::warn(
                        "robots.txt size",
                        Some(format!("{} KiB exceeds 500 KiB limit", body.len() / 1024)),
                    )
                    .with_rule("http/robots-size"),
                );
            }
            let policy = RobotsPolicy::parse(body);
            if policy.is_disallowed("*", "/") {
                findings.push(
                    Finding::fail(
                        "robots.txt crawlable",
                        Some("User-agent: * disallows `/`".to_owned()),
                    )
                    .with_rule("http/robots-crawlable"),
                );
            } else {
                findings.push(
                    Finding::pass("robots.txt", Some("present and crawlable".to_owned()))
                        .with_rule("http/robots-txt"),
                );
            }
        }
        None => {
            findings.push(
                Finding::warn("robots.txt", Some("missing or non-2xx".to_owned()))
                    .with_rule("http/robots-txt"),
            );
        }
    }

    match sitemap_xml {
        Some(body) if body.contains("<urlset") || body.contains("<sitemapindex") => {
            findings.push(
                Finding::pass("sitemap.xml", Some("valid XML sitemap".to_owned()))
                    .with_rule("http/sitemap"),
            );
        }
        Some(_) => {
            findings.push(
                Finding::warn(
                    "sitemap.xml",
                    Some("missing <urlset> or <sitemapindex> root".to_owned()),
                )
                .with_rule("http/sitemap"),
            );
        }
        None => {
            findings.push(
                Finding::warn("sitemap.xml", Some("missing or non-2xx".to_owned()))
                    .with_rule("http/sitemap"),
            );
        }
    }

    CheckReport::new("http", findings)
}

fn collect_json_ld_types(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::Array(items) => {
            for item in items {
                collect_json_ld_types(item, out);
            }
        }
        Value::Object(map) => {
            if let Some(ty) = map.get("@type") {
                match ty {
                    Value::String(s) if !s.trim().is_empty() => {
                        out.insert(s.trim().to_owned());
                    }
                    Value::Array(arr) => {
                        for entry in arr {
                            if let Some(s) = entry.as_str()
                                && !s.trim().is_empty()
                            {
                                out.insert(s.trim().to_owned());
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(graph) = map.get("@graph") {
                collect_json_ld_types(graph, out);
            }
        }
        _ => {}
    }
}

/// Evaluates title, meta description, canonical, lang, favicon, Open Graph, Twitter, and JSON-LD.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_seo(snapshot: &SiteSnapshot) -> CheckReport {
    let mut findings = Vec::new();

    match snapshot.title() {
        Some(title) => {
            findings.push(Finding::pass("Page title", Some(title)).with_rule("seo/title"));
        }
        None => findings.push(
            Finding::warn("Page title", Some("missing <title> element".to_owned()))
                .with_rule("seo/title"),
        ),
    }

    let meta = snapshot.meta_tags();
    match meta.get("description").filter(|v| !v.is_empty()) {
        Some(desc) => {
            findings.push(
                Finding::pass(
                    "Meta description",
                    Some(format!("{} chars", desc.chars().count())),
                )
                .with_rule("seo/meta-description"),
            );
        }
        None => {
            findings.push(
                Finding::warn(
                    "Meta description",
                    Some("missing <meta name=\"description\">".to_owned()),
                )
                .with_rule("seo/meta-description"),
            );
        }
    }

    match snapshot.html_lang() {
        Some(lang) => {
            findings.push(Finding::pass("<html lang>", Some(lang)).with_rule("seo/html-lang"));
        }
        None => {
            findings.push(
                Finding::warn("<html lang>", Some("missing lang attribute".to_owned()))
                    .with_rule("seo/html-lang"),
            );
        }
    }

    let canonicals = snapshot.canonicals();
    match canonicals.as_slice() {
        [] => findings.push(
            Finding::warn(
                "Canonical link",
                Some("missing rel=\"canonical\"".to_owned()),
            )
            .with_rule("seo/canonical"),
        ),
        [href] => {
            if Url::parse(href).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) {
                findings.push(
                    Finding::pass("Canonical link", Some(href.clone())).with_rule("seo/canonical"),
                );
            } else {
                findings.push(
                    Finding::warn(
                        "Canonical link",
                        Some(format!("non-absolute canonical href `{href}`")),
                    )
                    .with_rule("seo/canonical"),
                );
            }
        }
        many => findings.push(
            Finding::fail(
                "Canonical link",
                Some(format!("found {} canonical links (expected 1)", many.len())),
            )
            .with_rule("seo/canonical"),
        ),
    }

    let has_favicon = snapshot.html.select(&SEL_LINK).any(|el| {
        el.value().attr("rel").is_some_and(|rel| {
            rel.split_whitespace()
                .any(|tok| tok.eq_ignore_ascii_case("icon"))
        }) && el
            .value()
            .attr("href")
            .is_some_and(|h| !h.trim().is_empty())
    });
    if has_favicon {
        findings
            .push(Finding::pass("Favicon", Some("present".to_owned())).with_rule("seo/favicon"));
    } else {
        findings.push(
            Finding::warn("Favicon", Some("missing <link rel=\"icon\">".to_owned()))
                .with_rule("seo/favicon"),
        );
    }

    let has_og = meta.contains_key("og:title") && meta.contains_key("og:description");
    if has_og {
        findings.push(
            Finding::pass(
                "Open Graph",
                Some("og:title and og:description present".to_owned()),
            )
            .with_rule("seo/open-graph"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Open Graph",
                Some("missing og:title or og:description".to_owned()),
            )
            .with_rule("seo/open-graph"),
        );
    }

    if meta.contains_key("twitter:card") {
        findings.push(
            Finding::pass("Twitter Card", meta.get("twitter:card").cloned())
                .with_rule("seo/twitter-card"),
        );
    } else {
        findings.push(
            Finding::warn("Twitter Card", Some("missing twitter:card meta".to_owned()))
                .with_rule("seo/twitter-card"),
        );
    }

    let blocks = snapshot.json_ld_blocks();
    if blocks.is_empty() {
        findings.push(
            Finding::warn(
                "JSON-LD",
                Some("no application/ld+json blocks found".to_owned()),
            )
            .with_rule("seo/json-ld"),
        );
    } else {
        let mut types = BTreeSet::new();
        let mut invalid = 0usize;
        for raw in &blocks {
            match serde_json::from_str::<Value>(raw) {
                Ok(val) => collect_json_ld_types(&val, &mut types),
                Err(_) => invalid += 1,
            }
        }
        if invalid > 0 {
            findings.push(
                Finding::fail(
                    "JSON-LD syntax",
                    Some(format!("{invalid} malformed JSON-LD block(s)")),
                )
                .with_rule("seo/json-ld"),
            );
        } else {
            let detail = if types.is_empty() {
                format!("{} valid block(s)", blocks.len())
            } else {
                types.into_iter().collect::<Vec<_>>().join(", ")
            };
            findings.push(Finding::pass("JSON-LD", Some(detail)).with_rule("seo/json-ld"));
        }
    }

    CheckReport::new("seo", findings)
}

/// Runs native `clearway` WCAG rules over `&SiteSnapshot` and groups findings by rule ID.
#[must_use]
pub fn analyze_a11y(snapshot: &SiteSnapshot) -> CheckReport {
    let report = audit_html(&snapshot.body, &AuditOptions::default());
    if report.violations.is_empty() {
        return CheckReport::new(
            "a11y",
            vec![
                Finding::pass(
                    "WCAG accessibility",
                    Some(format!(
                        "0 violations across {} rules",
                        report.summary.rules_run
                    )),
                )
                .with_rule("a11y/wcag"),
            ],
        );
    }

    let mut grouped: BTreeMap<String, (Impact, String, usize, Vec<String>)> = BTreeMap::new();
    for v in &report.violations {
        let entry = grouped
            .entry(v.rule_id.clone())
            .or_insert_with(|| (v.impact, v.help.clone(), 0, Vec::new()));
        if matches!(v.impact, Impact::Critical | Impact::Serious) {
            entry.0 = v.impact;
        }
        entry.2 += 1;
        if entry.3.len() < 5 {
            entry.3.push(format!("{}: {}", v.selector, v.description));
        }
    }

    let findings = grouped
        .into_iter()
        .map(|(rule_id, (impact, help, count, items))| {
            let detail = format!("{count} instance(s): {help}");
            let finding = if matches!(impact, Impact::Critical | Impact::Serious) {
                Finding::fail(&rule_id, Some(detail))
            } else {
                Finding::warn(&rule_id, Some(detail))
            };
            finding
                .with_rule(format!("a11y/{rule_id}"))
                .with_items(items)
        })
        .collect();

    CheckReport::new("a11y", findings)
}
