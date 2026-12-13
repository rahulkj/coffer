# Architecture Decision Records

This directory contains Architecture Decision Records (ADRs) for **Coffer**, the encrypted secrets store (`cofferd` server and `keyring` CLI).

## Status legend

- **Accepted** — the decision is current and implemented.
- **Proposed** — under consideration (none at time of writing).
- **Superseded** — replaced by a newer ADR (link to replacement).

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-go-monorepo-with-cofferd-and-keyring-binaries.md) | Go monorepo with `cofferd` and `keyring` binaries | Accepted |
| [0003](0003-single-sql-store-supporting-postgres-and-sqlite.md) | Single SQL store supporting Postgres and SQLite | Accepted |
| [0004](0004-envelope-encryption-with-path-bound-aad.md) | Envelope encryption with path-bound AAD and key rotation | Accepted |
| [0005](0005-strict-hierarchical-secret-paths.md) | Strict hierarchical secret paths and segment alphabet | Accepted |
| [0006](0006-authorization-by-prefix-grants.md) | Authorization by prefix grants and personal namespaces | Accepted |
| [0007](0007-http-api-conventions-and-no-bulk-endpoints.md) | HTTP API conventions and no bulk endpoints | Accepted |
| [0008](0008-server-side-secret-generation-and-rotation-semantics.md) | Server-side secret generation and rotation semantics | Accepted |
| [0009](0009-typed-credentials-secret-versioning-and-audit.md) | Typed credentials, secret versioning, and audit logging | Accepted |
| [0010](0010-authentication-bootstrap-and-credential-hardening.md) | Authentication, bootstrap, and credential hardening | Accepted |
| [0011](0011-deployment-packaging-and-release-strategy.md) | Deployment, packaging, and release strategy | Accepted |
| [0012](0012-namespaces-as-first-segment-tenants.md) | Namespaces as first-segment tenants over prefix grants | Accepted (amends 0006) |
| [0013](0013-named-scoped-api-tokens.md) | Named, namespace-scoped API tokens distinct from login sessions | Accepted (amends 0010) |
| [0014](0014-post-quantum-hybrid-envelope-wrapping.md) | Post-quantum hybrid envelope wrapping by default | Accepted (amends 0004) |
| [0015](0015-transit-leases-and-dynamic-credentials.md) | Transit engine, leases, and dynamic credentials | Accepted |

## Creating a new ADR

1. Copy the next available number: `NNNN-short-title.md`.
2. Use the template sections: Status, Date, Context, Decision, Consequences.
3. Add the record to the index above.
4. Prefer documenting the decision and trade-offs as they exist now; link to code, `API.md`, or skill references where helpful rather than duplicating volatile details.
