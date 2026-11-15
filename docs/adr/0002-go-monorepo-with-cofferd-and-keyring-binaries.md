# ADR 0002: Go monorepo with `cofferd` and `keyring` binaries

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Coffer consists of a networked secrets server and a user/operator CLI. Both must share core domain concepts (path validation, credential types, crypto-adjacent behaviors at boundaries, API contracts) while remaining independently buildable and distributable. The project also needs reproducible builds, straightforward cross-compilation for release artifacts and container images, and a code layout that supports focused testing (unit, integration, and smoke tests).

## Decision

- Implement Coffer as a **single Go module/repository** (`github.com/rahulkj/coffer`) producing two primary binaries:
  - `cmd/cofferd` — the secrets server.
  - `cmd/keyring` — the CLI client and local utilities.
- Organize reusable logic under `internal/` packages with clear boundaries (e.g. `internal/server`, `internal/store`, `internal/crypto`, `internal/auth`, `internal/paths`, `internal/cli`, `internal/credtype`, `internal/rng`, `internal/metrics`, `internal/docs`).
- Keep sensitive/plaintext-handling responsibilities isolated (notably `internal/crypto` for encryption/decryption boundaries and server-side handling paths) and avoid leaking server-only dependencies into the CLI where not required.
- Use `Makefile` targets (`check`, `smoke`, build/release helpers) and CI workflows as the standard verification/build entry points.

## Consequences

- **Positive:** Shared types and validation logic reduce client/server drift; internal packages make dependency direction explicit; Go tooling provides fast builds, tests, and cross-platform binaries.
- **Positive:** One repository simplifies coordinated changes to API, storage, crypto, and CLI behavior.
- **Negative:** Internal package boundaries require discipline to prevent inappropriate coupling (especially around crypto, auth, and store concerns).
- **Negative:** Monorepo releases must consider both server image/binary and CLI artifacts; version stamping and release reproducibility become important (see ADR 0011).
- **Notes:** `internal/rng` exists to centralize generated-value primitives without pulling heavier server-only dependencies into the client where avoidable.
