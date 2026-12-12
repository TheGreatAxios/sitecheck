# sitecheck

Audit live websites for HTTP, SEO, accessibility, security headers, assets, AI readiness, tech/DNS intel, CSS theme hygiene, and email DNS from a single fetch.

## Install

```sh
brew install TheGreatAxios/tap/sitecheck
# or
cargo install sitecheck
```

## Quick Start

```sh
sitecheck https://example.com
sitecheck https://example.com --only http,seo,a11y,security
sitecheck https://example.com --strict --check-exposed --json
sitecheck mail example.com
```

## Configuration

Pass `--config sitecheck.toml` to set defaults and per-rule severity overrides (`off`, `warn`, or `error`) across all sections:

```toml
url = "https://example.com/"
only = ["http", "seo", "a11y", "security"]
strict = false
check_exposed = false
extra_paths = []

[rules]
"security/csp" = "error"
"agent/llms-txt" = "off"
```

## Reference

Run `sitecheck --help` for all options, or `sitecheck --llms` for machine-readable command documentation.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
