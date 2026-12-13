# Data plane: what the stores, keys and grants promise

Coffer is two things over one Postgres/SQLite: the history (audit log and
users), and the sealed tree of secrets. They sit on different trust
boundaries — the database can be stolen and opened with no key, and that
is the point.

## Envelope encryption

```
master key  ──PQ-hybrid wraps──►  per-secret DEK  ──AES-256-GCM──►  payload
```

Wraps are ML-KEM-1024 hybrid by default (ADR 0014): KEM ciphertext +
AES-GCM under HKDF(sharedSecret‖masterKey); the ML-KEM keypair is
derived from the master key via HKDF (no new stored secret). 1629-byte
wraps; legacy 60-byte wraps still Open (length discrimination) and
Rewrap upgrades them — including under the active key, so
`cofferd rekey` calls Rewrap for every row and compares bytes instead
of skipping active-key rows. Transit key blobs ride the same envelope.

Every ciphertext row carries its own `wrapped_dek` and `key_id`; rotating
a master key never touches payload bytes. (I.e. `Ring.Rewrap` touches ~60
bytes per row, not every row of every secret.)

Both AES-GCM steps include the secret's path as AAD. Moving a ciphertext
to a different path changes the AAD and the open fails — not a weakness we
ignore with big AADs; it's a deliberate property a stolen DB can't be
"renamed in place" to expose plaintext under a real name.

Rotating:

```sh
NEW=$(keyring keygen)
export COFFER_ACTIVE_KEY_ID=k2 COFFER_MASTER_KEY="$NEW"
export COFFER_OLD_KEYS="k1=$old-base64"
```

`k1` stays in `COFFER_OLD_KEYS` for wrapping nothing — old rows keep
decrypting using `k1`), until a rewrap pass flips every row to `k2`.
`COFFER_OLD_KEYS` is decrypt-only; it never mints new wrappers.

## One store, two dialects

`internal/store` carries a single set of queries written with `?`
placeholders. At exec time every call site goes through `s.rebind(q)` which
converts to `$1..$n` for Postgres and leaves sqlite alone.

Rules the writer relies on:

- Do not hand `$N` into the SQL text in this package. Every placeholder is
  `?`; Postgres positions are all synthesized.
- Timestamps are RFC3339 strings (UTC, second precision, lexicographically
  ordered) — both dialects compare text the same way, and the audit log
  orders by its auto-increment `id`, never by string-compare of `at`.
- Booleans are 0/1 ints in the schema; use the store helpers, not literal
  `true`/`false`.
- No `INSERT OR IGNORE`, `RETURNING`, `--` comments, dollar-quoting, or
  `text[]`. Those are the dialect roots that all break one side.
- Migrations run at process start, idempotent (`IF NOT EXISTS`), under an
  advisory lock so two replicas from the same image boot-safely against the
  same Postgres.

If you are tempted to add a per-dialect query, this is the signal to solve
it at the schema level (a portable view, or picking an expression both
engines accept), not a flagged driver branch — one dialect is always the
driver drifting.

## The segment alphabet

Letters, ASCII digits, `.` and `_`. Nothing else — `-`, `@`, `+` and `:` were
all removed.

It was narrowed on purpose, and the reasons are worth keeping because they
are not obvious from the result:

- **`:` was the worst of them.** A grant is `<prefix>:<modes>`, so a colon
  inside a prefix made `/a:b:read` parse as the prefix `/a` with the nonsense
  mode `b:read`. The grant syntax was ambiguous by construction and the
  alphabet is what resolved it.
- **`-`, `@`, `+`** mean something different in a different context every time:
  a flag, an `@` in a TOML table header, a `+` some tools decode to a space in
  a query string. A segment is an unquoted token in a shell, a YAML key and a
  URL path component, and the shortest alphabet all three agree on is the one
  to require.
- **`.` survives** because a secret whose name ends in an extension is real —
  `/services/tls/tls.crt` — and refusing the dot would push those to
  `tlscrt`, which is less readable and no safer. **`_`** survives as the one
  character allowed to join words inside a segment.

A consequence worth knowing: all four are unreserved in RFC 3986, so the
client's `escapePath` is now the **identity** on a valid path. It still
encodes, because "correctly encodes an untrusted string" should not be a
property that holds only while the alphabet happens to cooperate.

The client enforces the same alphabet, importing `paths.AllowedByte` rather
than restating it. Duplicating a validator is the documented convention
elsewhere in this repo, and it is right when the danger is the client drifting
*looser* — but here the expensive direction is the client accepting a path the
server refuses, which costs a round trip and an error about a character the
user was just told was fine.

## Minting values server-side

`POST /api/v1/secrets/generate` takes the **path in the body**, not the URL.

The REST-shaped alternative — `POST /api/v1/secrets/{path...}/generate` — is
more specific than the wildcard it shares a prefix with, so it wins route
precedence and answers for any path ending in `/generate`. That makes such a
secret unreachable by GET, PUT and DELETE. Keeping the verb off the path leaves
every path reachable by every verb.

Properties that are decisions, not accidents:

- **The value is never in the request.** The endpoint exists so a token can be
  minted without crossing the wire or being seen by the caller.
- **`reveal` defaults to false.** And when it is true the handler writes a
  second audit entry, `secret.read`, so "was this value ever disclosed" is
  answerable. The generate entry alone cannot say it.
- **An existing value is a 409**, not a silent rotation; the refusal names the
  version and the last writer.
- **`overwrite` on a missing path is also a 409.** A command that says
  "replace" must never be the thing that created a credential.
- **A note that is not re-sent is carried forward.** A generate replaces the
  value; it is not a second PUT that can quietly drop the metadata describing
  it. PUT clears the note, and that difference between the two verbs is
  deliberate.
- **`secret.generate` vs `secret.rotate`** are distinct audit actions. "Was
  this credential replaced" and "was this credential created" are different
  questions about the same path.

**Passwords only.** No server-side certificate generation: a private key
created next to the master key that opens every secret is a private key
created in the worst available place.

## There is no bulk endpoint

Neither import nor export has one. Both are N ordinary requests, each
authorized by the caller's grants on its own path and each audited as
`secret.write` — so `keyring export` cannot become a way around grants, and a
restore cannot be a privileged write mode in disguise. A bulk endpoint would be
the same authority with a much larger blast radius, in exchange for round
trips this store does not need.

## Authorizing a path between users

Grants are noun × verb, and **the most specific prefix picks the answer**,
whether it allows or denies:

```
alice: /team_a:read     bob: /team_b:read,write
alice tries /bob/…  →  no covering prefix → denied, fix is a better grant
alice tries /a/b/c  →  only /team_a:read matches → allowed if prefix matched
```

-`authorize()` returns an explicit "most specific" answer and a sentence
naming which grant did it; denials are audited like allows. `ui.Denied` is
what `keyring` prints — don't flatten it into a bare "403" in new code.
- Admins bypass grants. Use an admin only where a real human needs it;
scriptable motion belongs in a user with narrow grants.
- There is fix no global deny table yet: isolation is entirely grant
presence/absence. A "user sees nothing outside their paths" invariant holds
because `no grant → denied`, and there is no implicit read anywhere.

## What a user is

- Hashed with Argon2id at 64 MiB, so creating or disabling accounts is the
  only hot path.
- No "bad password policy" of composition rules — there is a small common
  blocklist, the normalized check treats `Password`, `Password1!`-style all
  equal, and no freehand rule that rotates annoys users into recycling
  cultures. Keep it that way.
- Tokens stored as sha256, revokable because the hash is enough. Two
  kinds share the table (ADR 0013): **session** tokens (login, 12h
  `COFFER_TOKEN_TTL`, unrestricted) and **named API tokens** (minted only
  by a session, confined to one namespace + mode, ttl optional — omitted
  means never expires, with `COFFER_ALLOW_NEVER_TOKENS` /
  `COFFER_TOKEN_MAX_TTL` as operator refusals). API tokens can never
  administer or mint; the token gate runs before the admin bypass, so an
  admin's API token stays scoped. Never-expiry is a flag plus a
  far-future `expires_at` sentinel (the column stays NOT NULL on both
  dialects; `PurgeExpiredTokens` is wired in `cmd/cofferd` at boot/daily).

## Namespaces and tokens (ADR 0012/0013)

- A namespace is the **first path segment**, flat, `users` reserved.
  Canonical paths never change — the AAD input is untouched, which is the
  whole reason for prefix-as-namespace over a storage column (that would
  need a reseal migration).
- Authorization order in `s.check`: token scope → prefix grants →
  namespace membership. Grants before membership is deliberate: existing
  denial messages name the deciding grant; membership only refuses
  someone grants admitted. Registered namespace ⇒ membership required
  (`reader` can't write, disabled refuses); unregistered ⇒ grant-only
  legacy; namespaces crystallise on first write/from grants (backfill on
  boot derives memberships only for rows it creates, so a removed member
  stays removed across restarts). `COFFER_NAMESPACES=false` is rollback.
- Rekey is wired: `cofferd rekey [--dry-run]` offline, live rows,
  `secret_versions` (`RekeyVersion`), and `transit_keys` blobs;
  resumable via the key_id pin, and it upgrades legacy wraps to PQ
  format even under the active key (compare returned bytes).

## Transit, leases, dynamic credentials (ADR 0015)

- Transit keys live in `transit_keys` (sealed blob, versioned) — no
  secrets-API route reads them. Verbs in body paths; encrypt/sign =
  write, decrypt/verify = read; audit `transit.*`. AES-256-GCM +
  Ed25519 (classical signatures until ML-DSA in stdlib).
- One `leases` registry: static (secret `expires_at`+`lease_id`,
  read → 410 after expiry, sweep marks revoked only) and
  dynamic-postgres (ephemeral role `VALID UNTIL`, revoke drops role +
  deletes secret). Sweeper runs from cmd/cofferd every 30s;
  `COFFER_DYNAMIC_PG_ADMIN_URL` gates the feature; `COFFER_LEASE_MAX_TTL`
  caps TTLs (default 8760h).
- Audit webhook (`COFFER_AUDIT_WEBHOOK_URL`): async buffered POSTs from
  both audit helpers after the DB append succeeds; drop-on-full, never
  blocks a request. DB log is the system of record.
- Keyring's current namespace is local config (`namespace` field) +
  `COFFER_NAMESPACE` + `--namespace` **before** the sub-command only
  (after it, the flag belongs to the command — `tokens create`). One
  `resolveArgPath`/`resolvePrefixArg`; absolute paths never rewritten.
