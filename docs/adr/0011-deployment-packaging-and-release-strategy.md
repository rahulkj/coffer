# ADR 0011: Deployment, packaging, and release strategy

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Coffer must be deployable as a server in containerized/Kubernetes environments and consumable as a CLI by developers and operators across platforms. The project also needs CI validation, reproducible release artifacts, and an image/deploy pipeline that works with the constraints of the target registry/build environment.

## Decision

- **Container image and runtime deployment**
  - Build and publish a multi-architecture server image for `cofferd` via CI/Docker Buildx.
  - Use Kubernetes manifests/templates (`k8s/`) rendered and validated in CI for target environments (e.g. `vm` and `pi` platforms) before commit/deploy promotion.
  - Rely on manifest validation tooling (`ci/validate-manifest*`) and explicit environment-driven rendering rather than hand-maintained rendered copies.
  - Keep `/healthz` (process/liveness) and `/readyz` (dependency/readiness, including DB) semantics distinct.
- **CI/CD pipeline**
  - Gate changes with formatting, vetting, unit tests, race tests, smoke tests, and shell linting.
  - Build/push images and deploy/promote manifests through automated workflow steps with environment-specific variables/secrets.
  - Treat tagged releases (`v*`) as release events with dedicated release publication logic decoupled from non-essential deploy/image steps where appropriate.
- **Release artifacts and distribution**
  - Produce reproducible CLI/server release archives and checksums (`ci/release`, `dist/`, `SHA256SUMS`) with stable packing/metadata choices so hashes are meaningful across environments.
  - Verify native binaries by execution and non-native binaries by format inspection in CI where execution is impractical.
  - Distribute `keyring`/`cofferd` via GitHub release artifacts and a Homebrew formula (`Formula/coffer.rb`) aligned with release tarballs/checksums (not source-build-at-install assumptions that would break reproducibility).
  - Document Homebrew installation constraints (tap requirements on newer Homebrew, private-repo authentication limitations) and provide direct-download alternatives.

## Consequences

- **Positive:** Repeatable build/test/release/deploy flow with environment validation reduces deployment drift and broken artifacts.
- **Positive:** Reproducible packaging makes checksums trustworthy and simplifies formula maintenance.
- **Positive:** Multi-arch images and cross-platform binaries support heterogeneous deployment targets.
- **Negative:** CI and release tooling are complex and contain environment-specific constraints (registry behavior, auth, platform verification, Homebrew/tap semantics) that must be understood when modified.
- **Negative:** Operational configuration surface (secrets, variables, replica counts, environment rendering inputs) must be managed carefully to avoid unsafe defaults or failed rollouts.
- **References:** `.github/workflows/deploy.yml`, `ci/`, `k8s/deployment.yaml`, `Dockerfile`, `Formula/coffer.rb`, `README.md`, `.opencode/skills/coffer/references/deploy-and-ci.md`.
