# sitecheck

Check a live website in one pass. Test HTTP status, SEO, accessibility, security headers, images, and email records.

[![CI](https://github.com/TheGreatAxios/sitecheck/actions/workflows/ci.yml/badge.svg)](https://github.com/TheGreatAxios/sitecheck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/TheGreatAxios/sitecheck)](https://github.com/TheGreatAxios/sitecheck/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

## Quickstart

```sh
sitecheck https://example.com
sitecheck https://example.com --only http,seo,a11y,security
sitecheck https://example.com --strict --check-exposed --json
sitecheck mail example.com
```

```text
╭─────────────────────────────────────────────╮
│ sitecheck                                   │
│ https://example.com/  ·  HTTP 200  ·  42 ms │
│  PASSED   ██████████████████░░  90%         │
│ 18 pass  ·  2 warn  ·  0 fail               │
╰─────────────────────────────────────────────╯
```

## Install

```sh
brew install TheGreatAxios/tap/sitecheck
cargo install sitecheck
```

Or build from source:

```sh
cargo install --path .
```

## Commands

| Command | What it does |
| --- | --- |
| sitecheck URL | Run all audit checks on a live site. |
| sitecheck URL --only LIST | Run only selected sections such as http, seo, a11y, or security. |
| sitecheck URL --strict --check-exposed | Fail on warnings and check for exposed files like .env or .git. |
| sitecheck URL --config FILE | Load defaults and rule overrides from a TOML config file. |
| sitecheck mail DOMAIN | Check email DNS records (MX, SPF, DMARC, DKIM, MTA-STS, BIMI). |

Run sitecheck --help for all flags, or sitecheck --llms for agent docs.

## Output and Design

- Shows clean cards, bars, and tables in a terminal. Outputs compact TOON when piped, or JSON with --json.
- Fetches the page once and feeds all nine audit sections, including built-in accessibility checks.
- Blocks requests to local and private IP addresses to prevent unsafe redirects. Uses zero unsafe Rust code.
- Exits with 0 when checks pass and 1 when checks fail. See [docs/configuration.md](docs/configuration.md) for config options.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.
