# Data plane: what the stores, keys and grants promise

Coffer is two things over one Postgres/SQLite: the history (audit log and
users), and the sealed tree of secrets. They sit on different trust
boundaries — the database can be stolen and opened with no key, and that
is the point.

## Envelope encryption

```
master key  ──wraps──►  per-secret DEK  ──encrypts──►  payload
```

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

## Authorizing a path between users

Grants are noun × verb, and **the most specific prefix picks the answer**,
whether it allows or denies:

```
alice: /team-a:read     bob: /team-b:read,write
alice tries /bob/…  →  no covering prefix → denied, fix is a better grant
alice tries /a/b/c  →  only /team-a:read matches → allowed if prefix matched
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
- Tokens stored as sha256, 12h default TTL, revokable because the hash is
  enough.
