# ADR 0013: Named, namespace-scoped API tokens distinct from login sessions

- **Status:** Accepted
- **Date:** 2026-12-12
- **Amends:** ADR 0010 (authentication hardening — "tokens have bounded TTL")

## Context

ADR 0010 made every bearer token a login session bounded by
`COFFER_TOKEN_TTL` (12h default). That is right for a human session and
wrong for automation: a CI job cannot re-enter a password every 12 hours,
so operators either set a huge session TTL (defeating the bound for the
laptop too) or share a password. What automation needs is a *named,
revocable, narrowly scoped* credential whose lifetime is chosen per
service — hours for a one-off job, years for a deploy bot, or never for a
long-lived integration — without extending the session that minted it.

## Decision

- Two token kinds share the `tokens` table: **session** tokens (password
  login, server-wide TTL, unrestricted) and **API** tokens (named,
  confined to one namespace and a read/write mode, optional expiry).
  Human durations accept `h/d/w/y` units (`d`=24h, `w`=7d, `y`=365d
  fixed — see `internal/ttl`).
- **Omitting the TTL means never expires**, for API tokens only. That
  default is only acceptable with its guardrails, which are part of the
  decision: a name is required (a forever token must be findable to
  revoke), a namespace scope is required, the scope must be no wider
  than the minting session's own access, minting/revoking requires a
  session token, and creation/revocation are audited
  (`token.create`/`token.revoke`) with a `coffer_tokens_never_expiring`
  metric so the population is visible.
- Operators may refuse forever tokens (`COFFER_ALLOW_NEVER_TOKENS=false`)
  or cap finite ones (`COFFER_TOKEN_MAX_TTL`); sessions are unaffected.
- Effective access is an **intersection evaluated per request**: the
  creator's current grants (already resolved per request) ∩ the token's
  namespace/mode. Revoking a grant, disabling the user, or revoking the
  token each cut it immediately. The token gate runs before the admin
  bypass, so an administrator's API token stays confined.
- API tokens **cannot administer** (users, grants, namespaces, tokens,
  audit) and cannot mint tokens — a leaked service credential must not
  become a persistence mechanism.
- Storage stays hash-only (SHA-256, as sessions). `expires_at` remains
  `NOT NULL` for portability across both dialects: never-expiring tokens
  store a far-future sentinel plus a `never_expires` flag, which is the
  authority.

## Consequences

- **Positive:** Automation gets least-privilege, individually revocable
  credentials; killing one service's access no longer means rotating a
  shared password, and a session's TTL can stay short.
- **Positive:** No new auth surface — same bearer mechanism, same
  per-request grant resolution, same audit log.
- **Negative:** A never-expiring token is a forever credential if it
  leaks; the mitigations are scoping, revocation, audit, and the metric,
  not expiry. Operators who cannot accept that trade-off set
  `COFFER_ALLOW_NEVER_TOKENS=false`.
- **Negative:** Session/API distinction must be checked at every
  administrative gate; forgetting it in a new handler would silently
  widen API tokens. `requireAdmin`/`requireSession` centralise it.
- **References:** `internal/server/tokens.go`, `internal/ttl`,
  `internal/store` token columns, `keyring tokens`, ADR 0010, ADR 0012.
