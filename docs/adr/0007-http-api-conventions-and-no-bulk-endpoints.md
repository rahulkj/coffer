# ADR 0007: HTTP API conventions and no bulk endpoints

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Coffer exposes secret management over an HTTP API consumed by the `keyring` CLI and potentially other trusted clients. The API must be predictable, scriptable, and secure by default, while preserving per-path authorization and auditability. Convenience features like bulk read/write endpoints can bypass intended access controls, complicate auditing, and increase blast radius.

## Decision

- Provide a JSON-over-HTTP API (v1) with consistent conventions:
  - Bearer-token authentication for protected endpoints (with specific unauthenticated exceptions such as health/docs/login as documented).
  - Structured error responses (`{"error":{"code","message"}}`) that avoid leaking secret values, tokens, or stack traces.
  - Request correlation via `X-Request-ID` (caller-supplied if valid, otherwise generated).
  - RFC 3339 UTC timestamps on the wire.
  - No CORS support (API intended for server-to-server/CLI usage).
- Keep secret operations path-scoped and explicit:
  - List returns metadata only (never values).
  - Read, write, delete, and history access operate on specific paths under grant checks.
  - `POST /api/v1/secrets/generate` carries the target path in the request body (not as a path suffix) to avoid route/precedence conflicts that would make paths ending in that verb unreachable.
- **Do not provide bulk "get all" or "write many" endpoints.**
  - Export/import are implemented as N ordinary requests, each individually authorized and audited.
  - This preserves least-privilege behavior and ensures audit logs reflect actual per-secret actions.

## Consequences

- **Positive:** Authorization and audit semantics remain uniform; bulk tooling cannot become a privilege-escalation or observability bypass.
- **Positive:** Simple, explicit API behavior is easier to secure, test, and reason about.
- **Positive:** CLI and automation can compose operations predictably.
- **Negative:** Large exports/imports require more round trips and may be slower than a hypothetical bulk API.
- **Negative:** Clients must handle pagination/listing and per-item errors explicitly.
- **References:** `API.md`, `internal/server/handlers.go`, `internal/server/generate.go`, `internal/cli/cmd_transfer*.go`.
