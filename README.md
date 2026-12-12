# sitecheck

[![CI](https://github.com/TheGreatAxios/sitecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/TheGreatAxios/sitecheck/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/sitecheck.svg)](https://crates.io/crates/sitecheck)
[![docs.rs](https://docs.rs/sitecheck/badge.svg)](https://docs.rs/sitecheck)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

`sitecheck` runs config-driven health checks on live websites. It checks HTTP behavior, SEO metadata, security headers, structured data, AI crawler rules, and WCAG accessibility.

## Install

Install with Homebrew (macOS and Linux):

```sh
brew install TheGreatAxios/tap/sitecheck
```

Install from [crates.io](https://crates.io/crates/sitecheck):

```sh
cargo install sitecheck
```

Or build from source:

```sh
git clone https://github.com/TheGreatAxios/sitecheck.git
cd sitecheck
cargo install --path .
```

## Quickstart

Create `sitecheck.toml` and run an audit:

```sh
sitecheck init https://example.com/
sitecheck run
sitecheck run --json --strict
sitecheck run --markdown
sitecheck indexnow --dry-run
sitecheck rules
```

Sample terminal output:

```text
sitecheck https://example.com/

[PASS] http
  [PASS] http/homepage-status — homepage: HTTP 200 https://example.com/
  [PASS] http/robots-txt — robots.txt: HTTP 200 (128 bytes) with Sitemap directive

[WARN] security_headers
  [WARN] security/csp — Content-Security-Policy: missing header; add a Content-Security-Policy restricting script and frame sources
    docs: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy

Result: PASSED (2 pass, 1 warn, 0 fail)
```

Override any rule severity (`off`, `warn`, or `error`) in `sitecheck.toml`:

```toml
[rules]
"seo/apple-touch-icon" = "warn"
"security/csp" = "error"
"http/llms-txt" = "off"
```

## Commands

| Command | Description |
| --- | --- |
| `sitecheck run` | Run enabled health checks from a `sitecheck.toml` file (`--config`, `--only`, `--strict`) |
| `sitecheck init <URL>` | Generate a starter `sitecheck.toml` for a URL (`--output`) |
| `sitecheck rules` | List all cataloged rules and their default severities |
| `sitecheck indexnow` | Submit site URLs to IndexNow after deploy (`--config`, `--dry-run`, `--url`) |
| `sitecheck security <URL>` | Audit HTTP security headers, cookies, HTTPS redirects, and optional exposed paths (`--check-exposed`) |
| `sitecheck mail <DOMAIN>` | Audit domain email authentication (MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI) |
| `sitecheck assets <URL>` | Audit HTML asset hygiene (images, lazy loading, blocking scripts, fonts, inline bloat) |
| `sitecheck agent <URL>` | Audit AI and agent readiness (`robots.txt` AI bots, `llms.txt`, JSON-LD, extractability) |
| `sitecheck intel <URL>` | Fingerprint tech stack, CDN/hosting, third-party scripts, and DNS/CAA/NS records |
| `sitecheck theme <URL>` | Audit CSS design tokens, color palette, typography, viewport, and stylesheet hygiene |
| `sitecheck full <URL>` | Fetch a URL once and run core, security, assets, agent, intel, theme, and mail audits (`--strict`, `--check-exposed`) |

## Output Formats and Discovery

`sitecheck` uses [`squelch`](https://crates.io/crates/squelch) for output formatting, field projection, token budgets, and command discovery. Interactive terminals show human text by default. Piped output defaults to `toon`.

| Flag | Description |
| --- | --- |
| `--format <FORMAT>` | Select `toon`, `json`, `yaml`, `md`, or `jsonl` output |
| `--json` | Shorthand for `--format json` |
| `--markdown` | Shorthand for `--format md` |
| `--full-output` | Wrap output in `{ ok, data\|error, meta }` envelope |
| `--filter-output <PATHS>` | Project output fields with comma-separated dot-paths and array slices |
| `--token-count` | Print estimated token count instead of the payload |
| `--token-limit <N>` | Limit output to `N` estimated tokens |
| `--token-offset <N>` | Start paginated output at token offset `N` |
| `--llms` | Print a compact Markdown command table and exit |
| `--llms-full` | Print the full Markdown command manifest and exit |
| `--schema` | Print JSON Schema for the active command and exit |
| `--llms-format <FORMAT>` | Select `toon`, `json`, `yaml`, `md`, or `jsonl` for discovery output |

Examples:

```sh
sitecheck run --format toon
sitecheck run --json --filter-output url,passed
sitecheck rules --markdown
sitecheck --llms
sitecheck run --schema
```

## Checks

Built-in checks cover 47 cataloged rules plus static WCAG 2.0, 2.1, and 2.2 HTML checks through Clearway under `[a11y]`. A check runs when its `[section]` appears in `sitecheck.toml`. `sitecheck init` enables all built-in sections.

| Section | Type | What it checks |
| --- | --- | --- |
| `[http]` | Built-in | Status codes, redirects, `robots.txt`, and sitemaps |
| `[seo]` | Built-in | Canonical tags, page metadata, favicons, and manifests |
| `[security_headers]` | Built-in | Security response headers and `security.txt` |
| `[structured_data]` | Built-in | JSON-LD schemas, Open Graph, and Twitter Cards |
| `[ai]` | Built-in | AI search and training bots in `robots.txt` |
| `[a11y]` | Built-in | Static HTML WCAG 2.0/2.1/2.2 accessibility via Clearway (no browser required) |
| `[indexnow]` | Opt-in | IndexNow verification key file check and `sitecheck indexnow` post-deploy submission |
| `[pagespeed]` | Opt-in | Google PageSpeed Insights category scores |
| `[lighthouse]` | Opt-in | Local Lighthouse runs in headless Chrome |
| `[axe]` | Opt-in | Live-browser WCAG accessibility audits via `@axe-core/cli` |
| `[search_console]` | Opt-in | Google Search Console sitemaps, URL inspection, indexing coverage, and crawl lag |

## Post-Deploy IndexNow and Indexing Tracking

Submit updated URLs to IndexNow after deploy. By default, `sitecheck indexnow` reads `[indexnow]` and submits all same-origin `/sitemap.xml` URLs. Pass `--url` to submit specific URLs instead.

```sh
wrangler deploy && sitecheck indexnow
sitecheck indexnow --dry-run --json
sitecheck indexnow --url https://example.com/ --url https://example.com/blog
```

See [examples/track-indexing.sh](examples/track-indexing.sh) for a cron or CI indexing history script.

## Documentation

- [Configuration reference](docs/configuration.md): all `sitecheck.toml` sections, rule overrides, and environment variables.
- [Extending and agent loops](docs/extending.md): adding check modules and running `--json --strict` in CI.
- [Example config](examples/sitecheck.toml): commented starter file.
- [Indexing tracker script](examples/track-indexing.sh): post-deploy IndexNow ping and JSONL health logger.
- [API docs on docs.rs](https://docs.rs/sitecheck) (or build locally with `cargo doc --no-deps --open`).

## License

Dual-licensed under MIT ([LICENSE-MIT](LICENSE-MIT)) or Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option.
