# ADR 0012: Namespaces as first-segment tenants over prefix grants

- **Status:** Accepted
- **Date:** 2026-12-12
- **Amends:** ADR 0006 (authorization by prefix grants)

## Context

Coffer's authorization is prefix grants over one shared path tree, plus an
implicit personal home per user (ADR 0006). That models *who may touch
which subtree* well, but a tenant is not just a subtree: teams need a named
boundary with its own membership, an on/off switch, and a working-folder
concept in the CLI (`cd`-like scoping) so relative paths resolve inside a
tenant instead of at the root. At the same time, the secret path is the
encryption AAD (ADR 0004), so any model that changes the canonical path
string forces a decrypt-and-reseal migration over every row.

## Decision

- Model a **namespace as the first path segment**, registered server-side:
  `/prod/db/password` belongs to namespace `prod`. Namespaces are flat
  (one segment, path alphabet, `users` reserved), never nested prefixes.
- Keep the canonical path byte-identical. There are deliberately **no
  namespace-scoped secret routes** — the namespace is in the path, so
  `/api/v1/secrets/{path...}` stays the one canonical route and the AAD
  input is unchanged. A future `namespace` storage column would require a
  reseal migration and is deferred until that cost buys something real.
- Enforce **membership as a ceiling in front of grants**, after the grant
  check passes: a registered namespace requires membership, `reader`
  members cannot write, and a disabled namespace refuses everyone
  non-admin. Guests: an *unregistered* first segment keeps the legacy
  grant-only behaviour, and a namespace crystallises on first write (the
  writer becomes a member) and from grants at user-management/backfill
  time — so creating a grant is enough to start, and explicit
  registration is for naming a tenant deliberately.
- Personal homes (`/users/<name>`) bypass the namespace gate: the
  implicit home grant is the whole of that namespace's policy, and
  reserving `users` is what stops a shared membership widening it.
- CLI current namespace is a local working-folder choice (config/env/
  `--namespace`), applied by one path-resolution helper to every
  path-taking command. Absolute paths are never rewritten; relative
  paths with no namespace set keep the legacy root-relative reading.
- Rollback is `COFFER_NAMESPACES=false` (enforcement off, rows kept).

## Consequences

- **Positive:** Tenancy with membership, disable, and CLI scoping at zero
  crypto-migration cost; existing ciphertexts, grants, versions, and
  exports are untouched.
- **Positive:** Denials name the failing gate (token scope, grant, or
  membership), so the fix is always one specific command.
- **Negative:** A namespace is a naming/membership boundary, not a crypto
  boundary — all tenants share the master key and the path tree. Stronger
  isolation (separate instances, per-namespace keys) remains out of scope.
- **Negative:** The "unregistered ⇒ grant-only" rule means enforcement
  turns on per subtree without an operator-visible switch flip; the
  registry (`keyring namespace list`) is the place to see what is live.
- **References:** `internal/server/authz.go` (`namespaceGate`,
  `ensureNamespaceForWrite`, `syncMemberships`), `internal/paths`
  (`NamespaceOf`, `ValidateNamespace`, `JoinNamespace`),
  `internal/cli/cmd_namespace.go`, ADR 0006.
