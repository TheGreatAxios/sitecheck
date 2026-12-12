# sitecheck

Audit live websites for SEO, accessibility, security headers, email DNS, assets, and AI crawler rules from a single fetch.

## Install

```sh
brew install TheGreatAxios/tap/sitecheck
# or
cargo install sitecheck
```

## Quick Start

```sh
sitecheck full https://example.com
sitecheck security https://example.com
sitecheck mail example.com
sitecheck agent https://example.com
```

## Reference

Run `sitecheck --help` for all commands and flags, or `sitecheck --llms` for machine-readable command documentation.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
