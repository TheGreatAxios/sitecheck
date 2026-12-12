# Configuration

`sitecheck` runs with zero configuration. Pass `--config sitecheck.toml` when you want saved defaults or per-rule severity overrides.

## Fields

- `url`: Default target URL when omitted on the command line.
- `only`: List of sections to run (`http`, `seo`, `a11y`, `security`, `assets`, `agent`, `intel`, `theme`, `mail`). Empty runs all sections.
- `strict`: Treat warnings as failures (non-zero exit code).
- `check_exposed`: Probe common sensitive paths such as `/.env` and `/.git/HEAD`.
- `extra_paths`: Additional paths to probe when `check_exposed = true`.
- `[rules]`: Map any rule ID (such as `"security/csp"` or `"agent/llms-txt"`) to `"off"`, `"warn"`, or `"error"`. Overrides apply uniformly across every section.
