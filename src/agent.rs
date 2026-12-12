use std::collections::BTreeMap;

use crate::check::{CheckReport, Finding};
use crate::snapshot::SiteSnapshot;

const AI_SEARCH_BOTS: &[&str] = &[
    "OAI-SearchBot",
    "ChatGPT-User",
    "Claude-SearchBot",
    "Claude-User",
    "PerplexityBot",
    "ExaSearchBot",
];

const AI_TRAINING_BOTS: &[&str] = &[
    "GPTBot",
    "ClaudeBot",
    "Google-Extended",
    "Applebot-Extended",
    "Meta-ExternalAgent",
    "CCBot",
];

const MIN_VISIBLE_WORDS: usize = 30;

/// Matches an RFC 9309 `robots.txt` path pattern (`*` wildcard, trailing `$` end anchor).
#[must_use]
pub fn robots_pattern_matches(pattern: &str, path: &str) -> bool {
    let (pat, anchored_end) = match pattern.strip_suffix('$') {
        Some(stripped) => (stripped, true),
        None => (pattern, false),
    };
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return if anchored_end {
            path == pat
        } else {
            path.starts_with(pat)
        };
    }

    let mut rest = path;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }

    if anchored_end {
        if let Some(last) = parts.last()
            && !last.is_empty()
        {
            return path.ends_with(last);
        }
        return rest.is_empty();
    }
    true
}

/// Multi-agent RFC 9309 `robots.txt` policy evaluator.
#[derive(Debug, Clone, Default)]
pub struct RobotsPolicy {
    groups: BTreeMap<String, Vec<(bool, String)>>,
}

impl RobotsPolicy {
    #[must_use]
    pub fn parse(content: &str) -> Self {
        let mut groups: BTreeMap<String, Vec<(bool, String)>> = BTreeMap::new();
        let mut current_agents: Vec<String> = Vec::new();
        let mut saw_rule = false;

        for raw_line in content.lines() {
            let line = raw_line
                .split_once('#')
                .map_or(raw_line, |(before, _)| before)
                .trim();
            let Some((key, val)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim();
            let val = val.trim();

            if key.eq_ignore_ascii_case("user-agent") {
                if saw_rule {
                    current_agents.clear();
                    saw_rule = false;
                }
                if !val.is_empty() {
                    current_agents.push(val.to_ascii_lowercase());
                }
            } else if key.eq_ignore_ascii_case("allow") || key.eq_ignore_ascii_case("disallow") {
                saw_rule = true;
                let is_allow = key.eq_ignore_ascii_case("allow");
                for agent in &current_agents {
                    let entry = groups.entry(agent.clone()).or_default();
                    if !val.is_empty() {
                        entry.push((is_allow, val.to_owned()));
                    }
                }
            }
        }

        Self { groups }
    }

    #[must_use]
    pub fn is_disallowed(&self, agent: &str, path: &str) -> bool {
        let key = agent.to_ascii_lowercase();
        let Some(rules) = self.groups.get(&key).or_else(|| self.groups.get("*")) else {
            return false;
        };

        let mut best: Option<(usize, bool)> = None;
        for (is_allow, pattern) in rules {
            if robots_pattern_matches(pattern, path) {
                let len = pattern.len();
                best = match best {
                    None => Some((len, *is_allow)),
                    Some((best_len, _)) if len > best_len => Some((len, *is_allow)),
                    Some((best_len, best_allow)) if len == best_len => {
                        Some((best_len, best_allow || *is_allow))
                    }
                    other => other,
                };
            }
        }

        best.is_some_and(|(_, is_allow)| !is_allow)
    }
}

fn has_content_signal(robots_body: &str) -> bool {
    robots_body.lines().any(|line| {
        let clean = line.split_once('#').map_or(line, |(b, _)| b).trim();
        clean
            .split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("content-signal"))
    })
}

fn is_valid_llms_markdown(content: &str) -> bool {
    let trimmed = content.trim();
    !trimmed.is_empty()
        && trimmed
            .lines()
            .any(|line| line.trim_start().starts_with("# "))
}

/// Audits AI crawler policies, `llms.txt`, `Content-Signal`, landmark, and text extractability.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn analyze_agent(
    snapshot: &SiteSnapshot,
    robots_txt: Option<&str>,
    llms_txt: Option<&str>,
    llms_full_txt: Option<&str>,
) -> CheckReport {
    let mut findings = Vec::new();

    let (blocked_search, blocked_training, has_signal) = match robots_txt {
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

    if blocked_search.is_empty() {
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
                    blocked_search.len()
                )),
            )
            .with_rule("agent/robots-ai-search")
            .with_items(blocked_search),
        );
    }

    if !blocked_training.is_empty() {
        findings.push(
            Finding::pass(
                "AI training crawlers",
                Some(format!(
                    "{} training bot(s) blocked",
                    blocked_training.len()
                )),
            )
            .with_rule("agent/robots-ai-training")
            .with_items(blocked_training),
        );
    }

    if has_signal {
        findings.push(
            Finding::pass("Content-Signal", Some("present in robots.txt".to_owned()))
                .with_rule("agent/content-signal"),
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

    let words = snapshot.visible_word_count();
    if words >= MIN_VISIBLE_WORDS {
        findings.push(
            Finding::pass(
                "Visible text",
                Some(format!("{words} words in initial HTML")),
            )
            .with_rule("agent/extractable-text"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Thin initial HTML",
                Some(format!(
                    "only {words} visible words (page may require JS rendering)"
                )),
            )
            .with_rule("agent/extractable-text"),
        );
    }

    if snapshot.has_main_landmark() {
        findings.push(
            Finding::pass(
                "Main landmark",
                Some("<main> or role=\"main\" present".to_owned()),
            )
            .with_rule("agent/main-landmark"),
        );
    } else {
        findings.push(
            Finding::warn(
                "Main landmark",
                Some("missing <main> or role=\"main\" landmark".to_owned()),
            )
            .with_rule("agent/main-landmark"),
        );
    }

    CheckReport::new("agent", findings)
}
