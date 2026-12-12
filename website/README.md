# Coffer Product Website

Static documentation/product website for Coffer (`cofferd` + `keyring`).

## Contents

- `index.html` — product overview, quick start, key concepts, links
- `pages/getting-started.html` — install, first server/login/secret, namespaces, CI tokens
- `pages/keyring.html` — complete `keyring` CLI reference (all commands, flags, typed credentials, config/env/exit codes)
- `pages/cofferd.html` — complete `cofferd` server reference (subcommands, every env var, storage/crypto, Postgres pools, key rotation, health/metrics)
- `pages/api.html` — easy-to-follow HTTP API documentation (auth, tokens, namespaces, secrets, users, audit, ops)
- `pages/advanced.html` — deep dives: authorization, tenancy, token policy, typed credentials, audit, backup/restore, scaling, troubleshooting, compatibility
- `pages/architecture.html` — architecture overview and ADR summaries
- `pages/diagrams.html` — Mermaid system/sequence/workflow diagrams
- `pages/workflows.html` — user, admin, API, CI/CD, and rotation workflows
- `pages/comparison.html` — comparison matrix
- `pages/releases.html` — release notes and install guidance
- `css/styles.css`, `js/main.js` — shared styling and navigation behavior

## Publishing (GitHub Pages)

This directory is published by `.github/workflows/pages.yml` (GitHub Pages via
Actions) as the project site at **https://rahulkj.github.io/coffer/** whenever
`website/` changes on `main`. All links are relative, so the site works under
that subpath. Preview locally with the server below (paths are identical).

## Local preview

Open `website/index.html` in a browser, or serve the directory with any static file server:

```bash
cd website
python3 -m http.server 8088
# then open http://localhost:8088
```

## Sources

Content is derived from repository documentation and implementation (e.g. `README.md`, `API.md`, `docs/adr/`, `docs/PLAN.md`, CI/workflow files). For authoritative details, refer to the source files and GitHub releases:

- https://github.com/rahulkj/coffer
- https://github.com/rahulkj/coffer/releases
