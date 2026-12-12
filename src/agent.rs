use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;
use url::Url;

use crate::check::{CheckError, CheckReport, Finding, Severity, format_audit_findings_text};
use crate::checks::ai::RobotsPolicy;
use crate::checks::http::{extract_all_canonicals, has_content_signal, parse_html_attr};
use crate::checks::structured_data::{extract_json_ld_blocks, extract_meta_tags};
use crate::snapshot::{PageSnapshot, SafeHttpClient, extract_open_tags, fetch_optional_text};

const AI_SEARCH_BOTS: &[&str] = &[
    "OAI-SearchBot",
    "ChatGPT-User",
    "Claude-SearchBot",
    "Claude-User",
    "PerplexityBot",
];

const AI_TRAINING_BOTS: &[&str] = &[
    "GPTBot",
    "ClaudeBot",
    "Google-Extended",
    "Applebot-Extended",
    "CCBot",
];

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Serialize)]
pub struct AgentReport {
    pub url: String,
    pub blocked_search_bots: Vec<String>,
    pub blocked_training_bots: Vec<String>,
    pub has_content_signal: bool,
    pub has_llms_txt: bool,
    pub has_llms_full_txt: bool,
    pub json_ld_types: Vec<String>,
    pub has_open_graph: bool,
    pub has_canonical: bool,
    pub visible_word_count: usize,
    pub has_main_landmark: bool,
    pub passed: bool,
    pub findings: Vec<Finding>,
}

impl AgentReport {
    #[must_use]
    pub fn to_check_report(&self) -> CheckReport {
        CheckReport::new("agent", self.findings.clone())
    }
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

const IGNORED_TEXT_TAGS: &[&str] = &["script", "style", "noscript", "svg"];

fn match_ignored_open_tag(bytes: &[u8], pos: usize) -> Option<&'static str> {
    let rest = bytes.get(pos + 1..)?;
    for &tag in IGNORED_TEXT_TAGS {
        if rest.len() >= tag.len() && rest[..tag.len()].eq_ignore_ascii_case(tag.as_bytes()) {
            let next = rest.get(tag.len()).copied();
            if matches!(next, Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')) {
                return Some(tag);
            }
        }
    }
    None
}

fn find_closing_tag_end(bytes: &[u8], start: usize, tag: &str) -> Option<usize> {
    let tag_bytes = tag.as_bytes();
    let mut i = start;
    while i + 2 + tag_bytes.len() <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + tag_bytes.len()].eq_ignore_ascii_case(tag_bytes)
        {
            let mut j = i + 2 + tag_bytes.len();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'>' {
                return Some(j + 1);
            }
        }
        i += 1;
    }
    None
}

fn extract_visible_words(html: &str) -> usize {
    let bytes = html.as_bytes();
    let mut words = 0usize;
    let mut in_word = false;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            in_word = false;
            if let Some(tag) = match_ignored_open_tag(bytes, i) {
                let Some(open_end_rel) = bytes[i..].iter().position(|&b| b == b'>') else {
                    break;
                };
                let open_end = i + open_end_rel;
                let self_closing = open_end > i && bytes[open_end - 1] == b'/';
                if self_closing {
                    i = open_end + 1;
                } else if let Some(close_end) = find_closing_tag_end(bytes, open_end + 1, tag) {
                    i = close_end;
                } else {
                    break;
                }
                continue;
            }

            match bytes[i..].iter().position(|&b| b == b'>') {
                Some(rel) => i += rel + 1,
                None => break,
            }
            continue;
        }

        if let Some(ch) = html[i..].chars().next() {
            if ch.is_whitespace() {
                in_word = false;
            } else if !in_word {
                words += 1;
                in_word = true;
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    words
}

fn is_valid_llms_markdown(content: &str) -> bool {
    let trimmed = content.trim();
    !trimmed.is_empty()
        && trimmed
            .lines()
            .any(|line| line.trim_start().starts_with("# "))
}

#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_agent(
    snapshot: &PageSnapshot,
    robots_txt: Option<&str>,
    llms_txt: Option<&str>,
    llms_full_txt: Option<&str>,
) -> AgentReport {
    let mut findings = Vec::new();

    let (blocked_search_bots, blocked_training_bots, has_signal) = match robots_txt {
        Some(content) => {
            let policy = RobotsPolicy::parse(content);
            let search: Vec<String> = AI_SEARCH_BOTS
                .iter()
                .filter(|bot| policy.is_disallowed(bot, "/"))
                .map(|bot| (*bot).to_owned())
                .collect();
            let training: Vec<String> = AI_TRAINING_BOTS
                .iter()
                .filter(|bot| policy.is_disallowed(bot, "/"))
                .map(|bot| (*bot).to_owned())
                .collect();
            (search, training, has_content_signal(content))
        }
        None => (Vec::new(), Vec::new(), false),
    };

    if blocked_search_bots.is_empty() {
        findings.push(
            Finding::pass(
                "AI search crawlers",
                Some("robots.txt allows AI search crawlers".to_owned()),
            )
            .with_rule("agent/robots-ai-search"),
        );
    } else {
        findings.push(
            Finding::warn(
                "AI search crawlers blocked",
                Some(format!(
                    "{} AI search crawler(s) disallowed in robots.txt",
                    blocked_search_bots.len()
                )),
            )
            .with_rule("agent/robots-ai-search")
            .with_items(blocked_search_bots.clone()),
        );
    }

    let has_llms_txt = llms_txt.is_some_and(is_valid_llms_markdown);
    let has_llms_full_txt = llms_full_txt.is_some_and(|c| !c.trim().is_empty());

    if has_llms_txt {
        let extra = if has_llms_full_txt {
            " (with llms-full.txt)"
        } else {
            ""
        };
        findings.push(
            Finding::pass("llms.txt", Some(format!("valid Markdown present{extra}")))
                .with_rule("agent/llms-txt"),
        );
    } else {
        findings.push(
            Finding::warn(
                "llms.txt",
                Some("missing or empty /llms.txt Markdown index".to_owned()),
            )
            .with_rule("agent/llms-txt"),
        );
    }

    let mut type_set = BTreeSet::new();
    for raw in extract_json_ld_blocks(&snapshot.body) {
        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
            collect_json_ld_types(&val, &mut type_set);
        }
    }
    let json_ld_types: Vec<String> = type_set.into_iter().collect();

    if json_ld_types.is_empty() {
        findings.push(
            Finding::warn(
                "Structured JSON-LD",
                Some("no application/ld+json blocks found".to_owned()),
            )
            .with_rule("agent/json-ld"),
        );
    } else {
        findings.push(
            Finding::pass("Structured JSON-LD", Some(json_ld_types.join(", ")))
                .with_rule("agent/json-ld"),
        );
    }

    let meta_tags = extract_meta_tags(&snapshot.body);
    let has_open_graph =
        meta_tags.contains_key("og:title") && meta_tags.contains_key("og:description");
    if has_open_graph {
        findings.push(
            Finding::pass(
                "Open Graph metadata",
                Some("og:title and og:description present".to_owned()),
            )
            .with_rule("agent/open-graph"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Open Graph metadata",
                Some("missing og:title or og:description".to_owned()),
            )
            .with_rule("agent/open-graph"),
        );
    }

    let has_canonical = !extract_all_canonicals(&snapshot.body).is_empty();
    if has_canonical {
        findings.push(
            Finding::pass(
                "Canonical URL",
                Some("rel=\"canonical\" present".to_owned()),
            )
            .with_rule("agent/canonical"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Canonical URL",
                Some("missing <link rel=\"canonical\">".to_owned()),
            )
            .with_rule("agent/canonical"),
        );
    }

    let visible_word_count = extract_visible_words(&snapshot.body);
    let has_main_landmark = !extract_open_tags(&snapshot.body, "main").is_empty()
        || !extract_open_tags(&snapshot.body, "article").is_empty()
        || extract_open_tags(&snapshot.body, "div").iter().any(|tag| {
            parse_html_attr(tag, "role").is_some_and(|r| r.eq_ignore_ascii_case("main"))
        });

    if visible_word_count < 30 {
        findings.push(
            Finding::warn(
                "Extractable text",
                Some(format!(
                    "only {visible_word_count} visible word(s) in static HTML (possible client-only shell)"
                )),
            )
            .with_rule("agent/extractable-text"),
        );
    } else {
        findings.push(
            Finding::pass(
                "Extractable text",
                Some(format!("{visible_word_count} visible words in static HTML")),
            )
            .with_rule("agent/extractable-text"),
        );
    }

    if has_main_landmark {
        findings.push(
            Finding::pass(
                "Semantic landmark",
                Some("<main> or <article> present".to_owned()),
            )
            .with_rule("agent/semantic-landmark"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Semantic landmark",
                Some("missing <main> or <article> content landmark".to_owned()),
            )
            .with_rule("agent/semantic-landmark"),
        );
    }

    let passed = !findings.iter().any(|f| f.severity == Severity::Fail);

    AgentReport {
        url: snapshot.final_url.to_string(),
        blocked_search_bots,
        blocked_training_bots,
        has_content_signal: has_signal,
        has_llms_txt,
        has_llms_full_txt,
        json_ld_types,
        has_open_graph,
        has_canonical,
        visible_word_count,
        has_main_landmark,
        passed,
        findings,
    }
}

pub async fn run_agent(url: &Url) -> Result<AgentReport, CheckError> {
    let client = SafeHttpClient::default();
    let snapshot = client.fetch_page(url).await?;
    let (robots_txt, llms_txt, llms_full_txt) = match snapshot.origin_url() {
        Some(origin) => tokio::join!(
            fetch_optional_text(&client, &origin, "/robots.txt"),
            fetch_optional_text(&client, &origin, "/llms.txt"),
            fetch_optional_text(&client, &origin, "/llms-full.txt"),
        ),
        None => (None, None, None),
    };
    Ok(analyze_agent(
        &snapshot,
        robots_txt.as_deref(),
        llms_txt.as_deref(),
        llms_full_txt.as_deref(),
    ))
}

#[must_use]
pub fn format_agent_text(report: &AgentReport) -> String {
    format_audit_findings_text(&format!("sitecheck agent {}", report.url), &report.findings)
}

#[cfg(test)]
mod tests {
    use url::Url;

    use super::analyze_agent;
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
            elapsed_ms: 8,
        }
    }

    #[test]
    fn passes_agent_ready_site_with_llms_and_json_ld() {
        let html = r#"<!doctype html><html lang="en"><head>
            <link rel="canonical" href="https://example.com/">
            <meta property="og:title" content="Example">
            <meta property="og:description" content="Example documentation site">
            <script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Example"}</script>
        </head><body><main><h1>Example</h1><p>One two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty twenty-one twenty-two twenty-three twenty-four twenty-five twenty-six twenty-seven twenty-eight twenty-nine thirty thirty-one.</p></main></body></html>"#;
        let robots = "User-agent: *\nAllow: /\nContent-Signal: search=yes\n";
        let llms = "# Example\n\n- [Docs](https://example.com/docs)\n";

        let report = analyze_agent(
            &snapshot_with_html(html),
            Some(robots),
            Some(llms),
            Some("# Full Docs\n"),
        );
        assert!(report.passed);
        assert!(report.has_llms_txt);
        assert!(report.has_llms_full_txt);
        assert!(report.has_content_signal);
        assert_eq!(report.json_ld_types, vec!["Organization"]);
        assert!(report.findings.iter().all(|f| f.severity == Severity::Pass));
    }

    #[test]
    fn detects_blocked_ai_search_bots_and_thin_spa_shell() {
        let html = r#"<!doctype html><html><body><div id="root"></div></body></html>"#;
        let robots = "User-agent: OAI-SearchBot\nDisallow: /\n";
        let report = analyze_agent(&snapshot_with_html(html), Some(robots), None, None);
        assert_eq!(report.blocked_search_bots, vec!["OAI-SearchBot"]);
        assert!(!report.has_llms_txt);
        assert!(!report.has_main_landmark);
        assert!(report.visible_word_count < 30);
    }

    #[test]
    fn strips_uppercase_script_style_and_svg_blocks_in_word_count() {
        let html = r#"<!doctype html><html><head>
            <STYLE>.hero { color: red; font-size: 16px; }</STYLE>
            <SCRIPT type="text/javascript">const secret = "one two three four five";</SCRIPT>
        </head><body>
            <SVG viewBox="0 0 10 10"><text>svg hidden words here</text></SVG>
            <p>Alpha beta gamma.</p>
        </body></html>"#;
        assert_eq!(super::extract_visible_words(html), 3);
    }
}
