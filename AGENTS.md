# AGENTS.md

## Mission

`sitecheck` audits live websites and email DNS from one bounded HTTP fetch.

## Hard Boundaries

- Keep SSRF checks, private-IP blocks, and response-size caps active on every network call.
- Keep private domains, personal paths, and secrets out of code, tests, and docs. Use RFC 2606 domains (`example.com`).
- Keep `unsafe_code = "forbid"` and zero `.unwrap()` or `.expect()` in production code.

## Core Rules

- Fetch the target page once into `SiteSnapshot`, then run pure deterministic checks.
- Keep CLI output TTY-aware via `squelch` (styled TTY, TOON when piped, JSON with `--json`).

## Verification

Run `cargo test --all-features` and `cargo clippy --all-targets --all-features -- -D warnings` with zero warnings.
