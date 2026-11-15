# ADR 0003: Single SQL store supporting Postgres and SQLite

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Coffer must be easy to run locally (developer laptops, quick evaluation, smoke tests) while also supporting durable, shared deployments in production-like environments. Maintaining separate persistence implementations per backend increases drift risk for correctness-critical behavior (secret storage, user/grant management, token revocation, audit logging, migrations).

## Decision

- Implement **one store layer** in `internal/store` that supports both **Postgres** and **SQLite** behind a common abstraction.
- Use shared query text with dialect handling confined to a small set of mechanisms:
  - `?` placeholders rewritten for Postgres where needed (`rebind`).
  - Driver-specific schema/DDL where required (`schemaFor` and related setup).
  - Portable SQL patterns only where both engines agree (e.g. avoiding driver-specific upsert/returning/comment/array idioms that break portability).
- Store timestamps as RFC3339 UTC text for consistent ordering/comparison across dialects; use store conventions for booleans and ordering.
- Run schema migrations at startup in an idempotent manner and use coordination appropriate for concurrent startup (e.g. advisory locking on Postgres) to make replica boots safe against the same database.
- Tune connection behavior per driver (e.g. conservative Postgres pooling; serialized writer behavior for SQLite with WAL/busy-timeout where applicable) to match engine characteristics.

## Consequences

- **Positive:** Low-friction local development (`sqlite`) and robust shared deployment (`postgres`) with one behavioral model.
- **Positive:** Reduces duplication and the chance that auth, audit, or secret semantics diverge by backend.
- **Positive:** Enables `make smoke` and tests to exercise realistic flows without external dependencies by default.
- **Negative:** SQL must be written with portability discipline; some engine-specific optimizations/features are intentionally unavailable.
- **Negative:** Dialect rewrite/migration logic becomes a critical correctness surface and must be tested carefully.
- **Notes:** The store persists ciphertext and metadata; plaintext handling remains outside the store (see ADR 0004).
