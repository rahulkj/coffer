# ADR 0001: Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Coffer has accumulated significant architectural and security decisions across its server (`cofferd`), CLI (`keyring`), cryptography, storage, API, and deployment pipeline. These decisions are encoded in code, tests, CI, and operational conventions, but were not captured in a dedicated, durable format. As the project evolves, contributors and operators need a stable place to understand *why* the system behaves the way it does (for example: strict path validation, no bulk endpoints, envelope encryption AAD, dual-database support) and what trade-offs were accepted.

## Decision

We will record important architecture decisions as Architecture Decision Records (ADRs) in `docs/adr/`.

- ADRs are numbered sequentially with a four-digit prefix (e.g. `0001-...`).
- Each ADR includes at least: **Status**, **Date**, **Context**, **Decision**, and **Consequences**.
- ADRs describe decisions that are materially hard to reverse or that shape security, correctness, operability, or contributor expectations. Routine implementation details belong in code, tests, `README.md`, `API.md`, or skills.
- New ADRs should be added when a significant decision is made or when an existing implicit decision is made explicit. Superseded decisions should be marked accordingly and linked to their replacement.

## Consequences

- **Positive:** Major design intent becomes discoverable and reviewable; future changes can be evaluated against prior rationale; onboarding is easier for contributors and operators.
- **Positive:** Security-sensitive invariants (path rules, encryption binding, authz semantics, audit behavior) have an explicit narrative alongside implementation.
- **Negative:** ADRs require maintenance to stay accurate; stale ADRs can mislead if not updated when decisions change.
- **Follow-up:** Keep `docs/adr/README.md` indexed and treat ADR updates as part of changes that alter architectural behavior.
