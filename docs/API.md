# Coffer HTTP API

This document describes the HTTP API served by `cofferd`. All paths are relative
to the server's base URL (e.g. `https://coffer.example.com`). The API speaks
JSON only; request and response bodies are UTF-8 JSON.

## Conventions

- **Base URL**: configured by the operator (`COFFER_LISTEN`, default `:8080`).
- **Content type**: send `Content-Type: application/json` on requests with a
  body. Responses are `application/json; charset=utf-8`.
- **Authentication**: every endpoint except `/healthz`, `/readyz`, `/docs` and
  `POST /api/v1/auth/login` requires `Authorization: Bearer <token>`. Tokens
  are obtained from login and live for `COFFER_TOKEN_TTL` (default 12h).
  `/metrics` accepts either an admin session or the server's
  `COFFER_METRICS_TOKEN`.
- **Request id**: every response carries `X-Request-ID`. A caller-supplied
  value is echoed when it is 1–64 characters of `[A-Za-z0-9._-]`; otherwise a
  fresh id is generated. The same id appears in the server's structured log.
- **Errors**: every error has one shape:

  ```json
  { "error": { "code": "Forbidden", "message": "..." } }
  ```

  `code` is the HTTP status text. `message` is written for a person and never
  contains a secret value, token or stack trace.
- **Timestamps**: RFC 3339 UTC strings (e.g. `2026-10-04T18:50:00Z`).
- **Booleans in storage**: JSON `true`/`false` on the wire.
- **No CORS**: the API does not implement CORS. Call it server-to-server.
- **No bulk endpoint**: there is no "get everything" or "write many" route.
  Export/import are N ordinary requests, each authorized on its own path.

## Authentication

### `POST /api/v1/auth/login`

Exchange a username and password for a bearer token.

Request body (max 4 KiB):

```json
{ "username": "admin", "password": "correct-horse-battery-staple" }
```

Response `200 OK`:

```json
{
  "token": "base64url-opaque-token",
  "expires_at": "2026-10-05T06:50:00Z",
  "user": {
    "id": "…", "username": "admin", "role": "admin",
    "grants": [], "home": "/users/admin"
  }
}
```

Failures (unknown user, wrong password, missing fields) all answer `401` with
the identical message `invalid username or password`, so the response does not
reveal which usernames exist. A disabled account answers `403 account is
disabled` only after the password has been verified. Repeated attempts from one
address answer `429` with a `Retry-After` header once the per-address limit
(`COFFER_LOGIN_RATE`, default 10 per minute) is exhausted.

### `POST /api/v1/auth/logout`

Revoke the presented token. Idempotent; answers `200`:

```json
{ "ok": true }
```

With no/invalid token the route still runs through auth and answers `401`.

### `GET /api/v1/auth/me`

The caller's identity and effective grants.

Response `200 OK`:

```json
{
  "id": "…", "username": "alice", "role": "user",
  "grants": [
    { "user_id": "…", "prefix": "/users/alice", "can_read": true, "can_write": true, "created_at": "…" }
  ],
  "home": "/users/alice"
}
```

For non-admins, `grants` is the list of `{user_id, prefix, can_read,
can_write, created_at}` entries, including the implicit personal-home grant.
`home` is the caller's private namespace (see [Authorization](#authorization));
it is omitted when `COFFER_PERSONAL_NAMESPACE=false`.

## Secrets

Paths are hierarchical and validated strictly (see [Path rules](#path-rules)).
A secret holds one string value, optionally a JSON object of named fields, plus
a type label and a note.

### `GET /api/v1/secrets`

List metadata of secrets the caller may read. Never returns values.

Query parameters:

| Param | Default | Meaning |
|---|---|---|
| `prefix` | `/` | path prefix to list under |
| `recursive` | `true` | `false` lists only the immediate level |
| `type` | (none) | filter to one credential type (unknown type → `400`) |

Response `200 OK`:

```json
{
  "prefix": "/",
  "recursive": true,
  "secrets": [
    { "path": "/services/api/db/password", "type": "password",
      "version": 1, "note": "primary",
      "created_at": "…", "updated_at": "…", "updated_by": "admin" }
  ],
  "count": 1
}
```

A non-admin with no explicit grants still sees their own `/users/<name>`
namespace; every other prefix returns an empty list (`200`), not an error.

### `GET /api/v1/secrets/{path}`

Read and decrypt one secret. The `{path}` wildcard captures the full path
including slashes.

Response `200 OK` (`secretResponse`):

```json
{
  "path": "/services/api/db/password",
  "type": "password",
  "value": "s3cr3t-value",
  "version": 1,
  "note": "primary",
  "key_id": "k1",
  "created_at": "…",
  "updated_at": "…",
  "updated_by": "admin"
}
```

Version history (same route, query parameter):

```
GET /api/v1/secrets/{path}?versions=N
```

`N` is a positive integer, capped at 100. Response:

```json
{
  "path": "/tokens/api",
  "versions": [
    { "path": "/tokens/api", "type": "password", "value": "three", "version": 3, … },
    { "path": "/tokens/api", "type": "password", "value": "two",   "version": 2, … }
  ]
}
```

Newest first. A bad `versions` value → `400`. A missing path → `404`.

### `PUT /api/v1/secrets/{path}`

Create or update a secret. Body (max 64 KiB):

```json
{
  "value": "s3cr3t-value",
  "type": "password",     // optional; inferred from value when absent
  "note": "primary"       // optional; PUT clears the note when omitted
}
```

- `value` is required (empty values are rejected for typed credentials; a bare
  `value` type with an empty string is also rejected).
- An explicit `type` is validated against its schema before encryption; an
  incomplete credential (e.g. `database` with no `password`) is `400`.
- An unknown field in the body is `400` (no silent ignore).

Response `200 OK` (`metaResponse`, no `value`):

```json
{
  "path": "/services/api/db/password",
  "type": "password",
  "version": 1,
  "note": "primary",
  "created_at": "…",
  "updated_at": "…",
  "updated_by": "admin"
}
```

Writing an existing path bumps `version`.

### `DELETE /api/v1/secrets/{path}`

Delete a secret and its version history.

Response `200 OK`:

```json
{ "ok": true, "path": "/services/api/db/password", "deleted": true }
```

A missing path → `404` (so a script can distinguish "already gone").

### `POST /api/v1/secrets/generate`

Mint a password **server-side** and store it. The path is in the body (not the
URL) so no path becomes unreachable behind a more specific route.

Request body (max 4 KiB):

```json
{
  "path": "/tokens/api",
  "length": 32,
  "alphabet": "hex",
  "symbols": false,
  "username": "",
  "type": "password",
  "note": "",
  "reveal": false,
  "overwrite": false
}
```

| Field | Default | Meaning |
|---|---|---|
| `path` | (required) | where to store it |
| `length` | 24 | 12–1024 |
| `alphabet` | `readable` | `readable`, `alnum`, `hex`, `base64` |
| `symbols` | false | add `-_=+.@` (refused with `hex`) |
| `username` | (none) | store as a `username`+`password` bundle |
| `type` | (inferred) | `password` or `user` only |
| `note` | (none) | kept from the existing value when empty on overwrite |
| `reveal` | false | return the value in the response (also gated on read) |
| `overwrite` | false | replace an existing value; `409` without it |

Rules:
- An existing value without `overwrite` → `409`, naming the current version
  and who last wrote it.
- `overwrite: true` on a path that does not exist → `409` (a "replace" must
  never silently create).
- Only `password`/`user` can be minted. Certificates and SSH keys need key
  material generated on the caller's machine.

Response `200 OK` (`generateResponse`):

```json
{
  "path": "/tokens/api",
  "type": "password",
  "version": 1,
  "note": "",
  "created_at": "…",
  "updated_at": "…",
  "updated_by": "admin",
  "alphabet": "hex",
  "length": 32
}
```

`value` is present only when `reveal: true` (and the caller has read access).

Audit verbs: `secret.generate` for a new path, `secret.rotate` for an
overwrite, plus `secret.read` when the value is revealed.

## Users (admin only)

All user-management routes require the `admin` role; non-admins get `403`.

### `GET /api/v1/users`

Response `200 OK`:

```json
{
  "users": [
    { "id": "…", "username": "alice", "role": "user", "disabled": false,
      "grants": [ { "user_id": "…", "prefix": "/team_a", "can_read": true, "can_write": false, "created_at": "…" } ],
      "created_at": "…", "updated_at": "…" }
  ],
  "count": 1
}
```

### `POST /api/v1/users`

Create a user and their initial grants. Body (max 64 KiB):

```json
{
  "username": "alice",
  "password": "another-strong-passphrase",
  "role": "user",
  "grants": [ { "prefix": "/team_a", "can_read": true, "can_write": false } ]
}
```

- `username` required; allowed chars `[A-Za-z0-9._-@+:]` (see server rules),
  max 64 chars.
- `password` required, min 12 chars, subject to the strength policy.
- `role` defaults to `user`; must be `admin` or `user`.
- `grants` optional.

Response `201 Created`: `userResponse` (with `grants`).

Conflicts (duplicate username) → `409`.

### `GET /api/v1/users/{name}`

Response `200 OK`: `userResponse`.

### `PATCH /api/v1/users/{name}`

Update any subset. Body (max 64 KiB):

```json
{
  "password": "new-passphrase",
  "role": "admin",
  "disabled": false,
  "grants": [ { "prefix": "/team_a", "can_read": true, "can_write": true } ]
}
```

All fields optional. A password change revokes the user's tokens. Disabling
revokes tokens. Demoting/disabling/deleting the last enabled admin → `409`.

Response `200 OK`: `userResponse`.

### `DELETE /api/v1/users/{name}`

Removes the account, grants and tokens.

Response `200 OK`:

```json
{ "ok": true, "deleted": "alice" }
```

## Audit

### `GET /api/v1/audit`

Admin only. Query: `limit` (default 100, max 1000), `actor` (filter).

Response `200 OK`:

```json
{
  "entries": [
    { "id": 1, "at": "…", "actor": "admin", "action": "secret.write",
      "path": "/services/api/db/password", "remote_addr": "10.0.0.1", "outcome": "allow" }
  ],
  "count": 1
}
```

Actions include `auth.login`, `auth.logout`, `secret.read`, `secret.write`,
`secret.delete`, `secret.generate`, `secret.rotate`, `user.create`,
`user.update`, `user.delete`. The log carries paths and outcomes, never values.

## Health

### `GET /healthz`

Liveness; does not touch the database.

Response `200 OK`:

```json
{ "ok": true, "uptime": "12s", "key_ids": ["k1"] }
```

### `GET /readyz`

Readiness; pings the database. `503` while the database is unreachable. The
failure body is the generic `database unreachable`; driver detail is written to
the server log, never returned.

Response `200 OK`:

```json
{ "ok": true, "driver": "sqlite", "time": "2026-10-04T18:50:00Z" }
```

### `GET /docs`

The embedded Markdown API reference (this document). Unauthenticated, because
a client needs it before it has a token.

### `GET /metrics`

Prometheus text exposition format (`text/plain; version=0.0.4`). Requires an
admin session, or `Authorization: Bearer <COFFER_METRICS_TOKEN>` when the
server sets a scrape token.

Series include `coffer_http_requests_total`,
`coffer_http_request_duration_seconds` (histogram),
`coffer_auth_logins_total`, `coffer_secret_operations_total`,
`coffer_database_ready`, `coffer_audit_append_failures_total`,
`coffer_uptime_seconds` and `coffer_build_info`.

Labels are bounded: the `route` label is the ServeMux pattern (for example
`/api/v1/secrets/{path...}`), never a concrete secret path, and there is no
per-user label. Metrics therefore cannot be used to enumerate secrets or
accounts.

## Path rules

- Must start with `/`.
- Must not end with `/` (except the root as a grant prefix).
- No `//`, no `.` or `..` segments.
- Segments: ASCII letters, digits, `.` and `_` only.
- Max 512 chars, max 32 segments, max 128 chars per segment.
- The root `/` is a prefix, not a secret path.

Violations → `400 invalid path: …`. The server rejects rather than normalizing,
so `/services//api` and `/services/api` are not the same path.

## Authorization

- Bearer token resolves to a user and their grants.
- Admins bypass grants (`/:read,write` implicitly).
- Every non-admin also receives an implicit `read,write` grant on
  `/users/<username>` (or `/users/<user-id>` when the username contains a
  character path segments do not allow). That namespace belongs to that user
  alone; another non-admin cannot read, write, delete or list it. An explicit
  admin grant on the same prefix replaces the implicit one, so an operator can
  narrow it. Disable the feature with `COFFER_PERSONAL_NAMESPACE=false`.
- Non-admins: most-specific (longest) matching grant decides; read is implied
  by write; delete is implied by write. A grant that can rewrite can delete.
- Listings are intersected with the caller's read grants in SQL.
- Denial messages name the deciding grant and the path.
- Audit and request-log addresses honor `X-Forwarded-For` only when the peer is
  in `COFFER_TRUSTED_PROXIES`; otherwise the peer address is used.

## Credential types

The `type` field is metadata on the same one-string value model. Accepted
types: `value`, `password`, `user`, `json`, `certificate`, `ssh`, `rsa`,
`database`, `registry`, `s3`, `aws`, `gcp`, `azure`, `smtp`, `ldap`, `redis`,
`kafka`, `oauth`, `webhook`, `credential`. Aliases are accepted on input
(`db`, `cert`, `tls`, `docker`, …). An empty type is inferred from the value
(`user`, `certificate`, `s3`/`aws`, `oauth`, `json`, or `value`).

When `type` is given explicitly on `PUT`, the value is validated against the
type's schema before encryption; an incomplete credential is refused (`400`).

## How secrets are stored (encryption)

Yes — every credential is encrypted at rest in the database using envelope
encryption, with the master key as the root of trust:

```
master key  ──wraps──►  per-secret DEK (32 random bytes)  ──encrypts──►  payload
```

- Each secret gets its own random 32-byte data encryption key (DEK).
- The payload is encrypted with the DEK using AES-256-GCM.
- The DEK is wrapped (encrypted) with a master key using AES-256-GCM.
- The database stores `wrapped_dek` (60 bytes), `nonce` (12 bytes),
  `ciphertext`, `key_id`, `path`, `type` (plaintext label), and metadata.
- The master key is **never stored**; it arrives via `COFFER_MASTER_KEY`
  (base64 of exactly 32 bytes) at process start. It wraps, but does not
  directly encrypt, payloads. An all-zero key is refused at boot.
- On SQLite, the database file and its WAL sidecars are chmod `0600` and the
  parent directory `0700`; `secure_delete` is enabled.
- Both GCM layers take the secret's path as additional authenticated data
  (AAD), so a ciphertext moved to another path fails to open.
- Rotating the master key only rewraps the ~60-byte DEK per row, not every
  payload (`Ring.Rewrap`).
- User passwords are hashed with Argon2id (not the master key). Bearer tokens
  are stored as SHA-256 hashes.

A stolen database alone is useless without the master key.

## Status codes

| Code | When |
|---|---|
| 200 | success |
| 201 | created (user) |
| 400 | bad path, bad JSON, unknown field/type, bad query |
| 401 | missing/invalid/expired/revoked token, bad login |
| 403 | forbidden (grant or role) |
| 404 | secret/user not found |
| 409 | conflict (duplicate user, existing value without overwrite, last admin) |
| 429 | too many login attempts (`Retry-After` says when to retry) |
| 500 | internal error |
| 503 | database unreachable (`/readyz`) |

## Examples

Login and read a secret:

```sh
TOKEN=$(curl -s -X POST "$URL/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"…"}' | jq -r .token)

curl -s "$URL/api/v1/secrets/services/api/db/password" \
  -H "Authorization: Bearer $TOKEN"
```

Write a secret:

```sh
curl -s -X PUT "$URL/api/v1/secrets/services/api/db/password" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"value":"s3cr3t","type":"password","note":"primary"}'
```

Mint a token server-side:

```sh
curl -s -X POST "$URL/api/v1/secrets/generate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"path":"/tokens/api","length":32,"alphabet":"hex","overwrite":false}'
```