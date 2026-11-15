# ADR 0009: Typed credentials, secret versioning, and audit logging

- **Status:** Accepted
- **Date:** 2026-11-15

## Context

Secrets are not all opaque strings: operators store passwords, usernames, database URLs, certificates/keys, cloud credentials, and other structured material. Coffer also needs operational traceability (who accessed or changed what, and when) and the ability to inspect recent historical values/versions for recovery and incident response, without weakening normal read/list behavior.

## Decision

- Support **typed credentials** in addition to plain values:
  - Secrets may carry a `type` (inferred or explicit) and structured fields/value representations validated according to credential-type rules.
  - Invalid/incomplete typed payloads are rejected before encryption/storage.
  - CLI/server interfaces provide mechanisms to read specific fields from typed/structured secrets when needed.
- Maintain **version history** for secrets:
  - Writes create new versions; reads can request recent version history (bounded) as a deliberate operation.
  - Metadata responses include version/key identifiers and timestamps needed for operator visibility.
- Record security-relevant events in an **audit log**:
  - Log access and mutation actions (including generation/rotation distinctions and denied attempts) with actor, path, action, and timestamp context.
  - Never record plaintext secret values, bearer tokens, or other sensitive material in audit entries.
  - Provide query/filter capabilities for administrative and operational review (e.g. by actor/path/denied state, follow/tail patterns via CLI).

## Consequences

- **Positive:** Typed validation catches malformed credentials early and improves interoperability for consumers.
- **Positive:** Version history enables controlled recovery and inspection workflows.
- **Positive:** Auditability supports incident response, compliance-oriented review, and debugging of authorization failures.
- **Negative:** Additional schema/logic complexity for type validation, version retention semantics, and audit storage/query performance.
- **Negative:** Audit and version features must be carefully bounded (limits, filtering, access control) to avoid excessive data exposure or resource use.
- **References:** `internal/credtype`, `internal/store`, `internal/server`, `API.md`, `keyring audit/get/ls` behavior.
