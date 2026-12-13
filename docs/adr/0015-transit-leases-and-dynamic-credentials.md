# ADR 0015: Transit engine, leases, and dynamic credentials

- **Status:** Accepted
- **Date:** 2026-12-12
- **Amends:** ADR 0007 (no bulk endpoints — unchanged), ADR 0009 (typed credentials/versioning — extended)

## Context

Coffer deliberately excluded Vault's headline engines: no dynamic
secrets, no leases, no transit. Customer and market evidence (Vault,
AWS Secrets Manager, and peers) consistently rank exactly those three
as the reasons teams adopt a secrets platform: on-demand short-lived
credentials instead of static passwords, encrypt/sign-as-a-service so
applications never hold keys, and lifecycle machinery (renew/revoke/
expiry) that makes short-lived credentials operable. The gap was a
scope decision, not a technical impossibility — the envelope, grants,
audit, and namespace machinery from ADR 0006/0012/0014 already provide
the substrate.

## Decision

- **Transit engine:** versioned keys (AES-256-GCM encrypt/decrypt,
  Ed25519 sign/verify) whose material is sealed server-side in a
  dedicated `transit_keys` table — never readable through the secrets
  API. Ciphertexts/signatures are `v<n>:<base64>`; rotation appends a
  version and old versions keep working. Authorization mirrors Vault:
  encrypt/sign need write, decrypt/verify need read, all audited
  (`transit.*`). Paths travel in request bodies (the `/secrets/generate`
  shadowing rule).
- **Leases:** one registry (`leases`) for two kinds. Static leases ride
  ordinary secrets (`PUT` with `ttl_seconds`): reads past expiry answer
  `410`; renew/revoke act on the live row without rewriting values.
  Dynamic leases back ephemeral Postgres roles (see below).
- **Dynamic Postgres credentials:** `POST /api/v1/database/creds` mints
  a random-login role (`CREATE ROLE … VALID UNTIL <expiry>`, grants on
  the target database via an operator-supplied admin connection,
  `COFFER_DYNAMIC_PG_ADMIN_URL`), stores it as a leased user-bundle
  secret, and returns it once. Revoke/expiry drops the role
  (terminating its sessions) and deletes the secret. A 30-second
  sweeper enforces expiries; `VALID UNTIL` is the backstop while the
  server is down. One database engine (Postgres) at a time — MySQL,
  Mongo, and cloud-STS issuers are follow-ups behind the same lease
  registry and API shape.
- **Audit streaming:** entries optionally POST as JSON to
  `COFFER_AUDIT_WEBHOOK_URL` from a buffered async worker — best-effort,
  never blocking a request (the database log stays the system of
  record).
- Deliberately still out of scope: cloud dynamic credentials (AWS/GCP/
  Azure STS), server-side PKI issuance beyond local `certgen`, OIDC/
  Kubernetes auth methods, scheduled rotation of static secrets, and
  a web UI. The lease registry and transit API are designed so each of
  those lands as an addition, not a redesign.

## Consequences

- **Positive:** Coffer now covers the three capabilities buyers compare
  on, with its existing properties intact (grant-checked, audited,
  namespace-scoped, PQ-wrapped at rest) — dynamic DB passwords and
  transit keys get the same envelope treatment as every other secret.
- **Positive:** Static passwords stop being forever credentials the
  moment an operator sets a TTL; ephemeral DB roles bound blast radius
  to minutes/hours instead of rotation cadences.
- **Negative:** Dynamic credentials make `cofferd` a privileged actor
  against the target database (admin connection) — that credential now
  needs the same care as the master key, and the feature is off unless
  explicitly configured.
- **Negative:** Lease enforcement is read-time for static secrets
  (410) — a client that cached a value keeps it until its own expiry,
  same as tokens. Short TTLs are the mitigation, as everywhere.
- **References:** `internal/server/transit.go`, `internal/server/leases.go`,
  `COFFER_DYNAMIC_PG_ADMIN_URL`, `COFFER_AUDIT_WEBHOOK_URL`, ADR 0012/0014.
