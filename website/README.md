# Coffer Product Website

Static documentation/product website for Coffer (`cofferd` + `keyring`).

## Contents

- `index.html` — product overview, quick start, key concepts, links
- `pages/api.html` — easy-to-follow HTTP API documentation
- `pages/architecture.html` — architecture overview and ADR summaries
- `pages/diagrams.html` — Mermaid system/sequence/workflow diagrams
- `pages/workflows.html` — user, admin, API, CI/CD, and rotation workflows
- `pages/comparison.html` — comparison matrix
- `pages/releases.html` — release notes and install guidance
- `css/styles.css`, `js/main.js` — shared styling and navigation behavior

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
