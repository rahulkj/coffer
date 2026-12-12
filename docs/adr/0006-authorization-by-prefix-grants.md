# ADR 0006: Authorization by prefix grants and personal namespaces

- **Status:** Accepted (amended by ADR 0012)
- **Date:** 2026-11-15
- **Amendment (2026-12-12):** registered namespaces add a membership
  ceiling on top of grants — see ADR 0012. The grant model below is
  unchanged and remains the prefix decision inside a namespace.

## Context

Coffer must allow multiple users and automation identities to access different subsets of secrets with least privilege, while keeping authorization decisions explainable and auditable. The data model is hierarchical by path, so authorization naturally aligns with path prefixes. The system also needs a safe default private area for non-admin users.

## Decision

- Authorize secret access using **prefix grants** with explicit capabilities (read and/or write modes) over path prefixes.
- Resolve access using **most-specific prefix** matching (segment-aware prefix semantics), so narrower grants take precedence over broader ones in overlapping cases.
- Treat absence of an applicable grant as denial for non-admin users (no implicit global read).
- Grant administrators full access bypass semantics appropriate for operator workflows; non-admin access is constrained by explicit grants plus optional personal namespace behavior.
- Provide an implicit **personal namespace** for non-admin users (e.g. `/users/<username-or-id>`) with read/write access by default, configurable via server settings (`COFFER_PERSONAL_NAMESPACE` behavior).
- Ensure denied attempts are auditable/observable with actionable context (including which grant/policy decision applied) rather than opaque failures where possible.

## Consequences

- **Positive:** Authorization maps directly to the path hierarchy; policies are compact, composable, and easy to reason about.
- **Positive:** Most-specific matching enables safe delegation patterns (broad read with narrower overrides, scoped service access, etc.).
- **Positive:** Personal namespaces support self-service secret storage without granting cross-user visibility.
- **Negative:** Correct prefix matching and grant ordering/selection are security-critical; implementation errors can over- or under-grant access.
- **Negative:** Path design becomes part of access-control design; poor path taxonomy can complicate policy management.
- **References:** `internal/server` authz logic, `internal/paths`, `API.md`, `keyring users` commands.
