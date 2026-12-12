# `.envrc` that holds **no secrets** — just paths into Coffer

Goal: the file you `source` keeps only non-sensitive pointers, and every
real secret is fetched with `keyring` at shell startup, into env vars.

Values live in Coffer's store; `.envrc` only knows the server URL, which
user holds what, and the paths in the tree. That makes the file safe to
commit, tweak, and share — stealing the file no longer steals anything
that opens a door.

## What it looks like

```
# --- .envrc --------------------------------------------------------------

_coffer_get() {
    # Fetch ONE field from Coffer via keyring. For a secret whose value is
    # a JSON object, that name is read out of the stored bytes; for opaque
    # values, the metadata key `value` hands back the whole body.
    #   _coffer_get <path> <field-or-value>
    keyring get "$1" --field "$2" 2>/dev/null
}

export COFFER_SERVER="http://127.0.0.1:8080"

# user credentials: stored as a username+password JSON bundle
export DATABASE_URL="postgres://app:$(_coffer_get /prod/database password)@db.internal:5432/app"

# opaque value: one metadata lookup ships the whole blob
export DEPLOY_TOKEN="$(_coffer_get /prod/api-keys value)"

# PEM bundle: three optional fields under one path
export TLS_CERT="$(_coffer_get /prod/tls cert)"

unset -f _coffer_get
```

## Seeding Coffer so `keyring get ...` finds these

```sh
export COFFER_SERVER=http://127.0.0.1:8080
keyring login --user admin

# user credentials — stored as a bundle, one value worth of username+password
keyring set /prod/database --username app --password 's3cr3t-db-pass'

# a PEM bundle
keyring set /prod/tls \
  --field cert=./fullchain.pem \
  --field key=./privkey.pem \
  --field ca=./ca.pem

# any opaque value (api token, connection string, literal YAML)
printf 'super-secret-token' | keyring set /prod/api-keys
```

`.envrc` with that first block works standalone:

```sh
keyring login --user admin       # once per session
source .envrc                    # fetches into env
echo "$DATABASE_URL"             # postgres://app:s3cr3t...
```

If `keyring` is not signed in, every `_coffer_get` call fails and prints
the honest hygiene hint ("run `keyring login`") on stderr, so a broken
`source .envrc` reads like a stack trace you made yourself — not silently
blank variables.

## Safety notes

* Nothing secret lands on disk. rotations are one command away
  (`keyring set /prod/database --username app --password NEW`), not at
  `vi .envrc`.
* Authorization is per path — see the `grant` model: a CI user can hold
  `/prod/api-keys:read` without touching `/prod/database`. That boundary is
  the same one every other `keyring` call hits; nothing is unauthenticated.
* The 12-hour **session** token TTL applies to sourced usage like any
  other: `keyring login` again when a shell starts printing "invalid or
  expired token". For CI shells that should not log in at all, mint a
  named token instead — `keyring tokens create --name envrc --namespace
  prod --mode read` (never expires unless `--ttl` is given) — and source
  with `COFFER_TOKEN=<value>`; it can read only inside `prod` and cannot
  administer anything.
* With a current namespace (`keyring namespace use prod`), the paths
  above can drop their prefix: `_coffer_get database password` reads
  `/prod/database`, because relative paths resolve under `/prod/`.
