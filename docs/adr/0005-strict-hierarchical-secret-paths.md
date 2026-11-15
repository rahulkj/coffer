# ADR 0005: Strict hierarchical secret paths and segment alphabet

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Secrets in Coffer are addressed by hierarchical paths used across API routes, authorization checks, storage lookups, audit records, and CLI UX. Ambiguous or normalized path forms can create security gaps (e.g. ACL bypass via alternate encodings or `..`/`//` tricks), parsing ambiguity (notably with grant syntax), and inconsistent behavior between clients and server.

## Decision

- Treat secret paths as **strict, validated identifiers** (not normalized user input):
  - Must start with `/`, must not end with `/` (except root semantics where explicitly allowed for prefixes), no empty segments/`//`, no `.`/`..` traversal segments.
  - Enforce length and depth bounds (path/segment limits) to prevent abuse and unbounded resource usage.
- Restrict each path segment to a conservative ASCII alphabet: **letters, digits, `.` and `_`**.
  - This excludes characters that create parsing or interoperability ambiguity in grants, shells, URLs, YAML/TOML contexts, and related tooling (including `:` which would conflict with grant encoding).
  - `.` is permitted to support common filename-like secret names (e.g. certificate material names); `_` supports intra-segment word separation.
- Enforce the same validation rules client-side and server-side, sharing the canonical rule/predicate where practical to prevent drift.
- Reject invalid paths with explicit errors rather than silently rewriting them.

## Consequences

- **Positive:** The string presented by a user, authorized by policy, stored in the database, and recorded in audit logs is the same string, reducing ACL confusion and bypass risk.
- **Positive:** A narrow, URL/shell-friendly alphabet simplifies client encoding behavior and cross-tool interoperability.
- **Positive:** Grant parsing remains unambiguous.
- **Negative:** Some previously "convenient" names (containing `-`, spaces, unicode, or other punctuation) are not representable and require naming conventions.
- **Negative:** Path validation becomes a compatibility contract; changing it is a breaking/security-sensitive decision.
- **References:** `internal/paths`, `internal/cli` path handling.
