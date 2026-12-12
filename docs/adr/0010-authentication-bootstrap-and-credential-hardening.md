# ADR 0010: Authentication, bootstrap, and credential hardening

- **Status:** Accepted (amended by ADR 0013)
- **Date:** 2026-11-15
- **Amendment (2026-12-12):** "bounded TTL" now applies to **session**
  tokens. Named API tokens (ADR 0013) are a second kind with per-token,
  optionally infinite, lifetimes under explicit operator policy. Hashing,
  revocation, uniform login failures, rate limiting, and bootstrap-once
  below are unchanged.

## Context

Coffer gates access to high-value material. Authentication, token handling, password policy, initial bootstrap, and request hardening must resist common attacks (credential stuffing, token leakage, enumeration, slow-hash DoS pressure, confused proxy trust) while remaining operable in automated deployments.

## Decision

- Use **username/password login** to mint **bearer tokens** for API access:
  - Passwords are verified using a memory-hard KDF (Argon2id with strong parameters in production paths).
  - Issued tokens are stored/compared using non-reversible digests (e.g. SHA-256 hashes) so database disclosure does not reveal usable bearer tokens.
  - Tokens have bounded TTL and can be revoked (logout/server-side invalidation paths).
- Apply pragmatic password strength controls:
  - Enforce minimum/maximum length and reject known-weak/common values and structurally predictable patterns.
  - Avoid complex composition rules that encourage weak mutations; prefer blocklist/entropy-oriented checks.
- Harden login and identity behavior:
  - Use uniform credential-failure responses to avoid username enumeration.
  - Rate-limit login attempts per source address (configurable) and return retry guidance when limited.
  - Distinguish disabled-account handling only after credential verification where applicable.
- Provide a secure **bootstrap** flow:
  - Create the initial admin only when no users exist (one-time gate) to prevent stale bootstrap credentials from reasserting access on restart/redeploy.
  - Generate and log a bootstrap admin password once if not explicitly provided, favoring explicit operator provisioning in managed deployments.
- Include transport/request hardening controls appropriate for a secrets API:
  - Configurable trusted proxy handling (for correct client attribution behind proxies/load balancers).
  - Separate liveness/readiness endpoints with database-aware readiness to avoid restart storms during dependency outages.
  - Optional metrics access controls (admin session or dedicated metrics token).

## Consequences

- **Positive:** Strong baseline protection for stored credentials and session tokens; reduced enumeration and brute-force effectiveness.
- **Positive:** Bootstrap behavior is predictable and resistant to accidental privilege reset.
- **Positive:** Operational probes and proxy trust settings support safer production deployments.
- **Negative:** Memory-hard password verification is intentionally expensive and must be bounded/rate-limited to protect availability.
- **Negative:** Security controls (rate limits, proxy trust, token TTL, bootstrap secrets handling) require correct configuration to realize their benefits.
- **References:** `internal/auth`, `internal/server` (bootstrap, ratelimit, handlers, proxy, probes), `cmd/cofferd`.
