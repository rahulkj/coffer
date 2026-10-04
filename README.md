# Coffer

![Build & Deploy](https://github.com/rahulkj/coffer/actions/workflows/deploy.yml/badge.svg)
![Stars](https://img.shields.io/badge/Stars-PRIVATE_REPO-lightgrey)
![Go Version](https://img.shields.io/badge/Go_Version-PRIVATE_REPO-lightgrey)
![License](https://img.shields.io/badge/License-PRIVATE_REPO-lightgrey)
![Release Downloads](https://img.shields.io/badge/Release_Downloads-PRIVATE_REPO-lightgrey)
![Visitors](https://img.shields.io/badge/Visitors-PRIVATE_REPO-lightgrey)

<!-- When the repo goes public, replace the four PRIVATE_REPO badges above with:
![Stars](https://img.shields.io/github/stars/rahulkj/coffer?style=flat)
![Go Version](https://img.shields.io/github/go-mod/go-version/rahulkj/coffer)
![License](https://img.shields.io/github/license/rahulkj/coffer)
![Release Downloads](https://img.shields.io/github/downloads/rahulkj/coffer/total?style=flat)
![Visitors](https://img.shields.io/github/watchers/rahulkj/coffer?style=flat)
-->

**Coffer** *(n.)* — a small, strongly made box for holding valuables.

Coffer is an encrypted secrets store: a Go server (`cofferd`) that keeps every
secret encrypted at rest in a database, and a Go CLI (`keyring`) that
authenticates against it and saves, reads and deletes secrets **by path**.

```
$ keyring set services/api/db/password          # value read from stdin, no echo
· version 1, key k1, updated 2026-10-04 18:50Z by admin

$ keyring get services/api/db/password --raw | psql --no-password -c 'SELECT 1' 2>/dev/null
```

Vault-like in shape, deliberately smaller in scope: no leases, no transit
engine, no dynamic credentials. What it does — authenticate, encrypt, grant,
audit — it does completely.

---

## Contents

- [Quick start](#quick-start)
- [Concepts](#concepts)
- [`keyring` — the CLI](#keyring--the-cli)
- [`cofferd` — the server](#cofferd--the-server)
- [How secrets are stored](#how-secrets-are-stored)
- [The security model](#the-security-model)
- [Deploying](#deploying)
- [Development](#development)
- [Project layout](#project-layout)
- [OpenCode skills](#opencode-skills)

---

## Quick start

No Postgres needed — this is a SQLite server you can run in ten seconds:

```sh
make build
export COFFER_MASTER_KEY="$(./bin/keyring keygen)"    # exactly 32 bytes
./bin/cofferd &
```

The bootstrap admin password is generated and printed **once** to the log:

```sh
grep -i password server.log
```

Then, from another shell:

```sh
export COFFER_SERVER=http://127.0.0.1:8080
./bin/keyring login --user admin

printf 'hunter2-but-longer' | ./bin/keyring set services/api/db/password
./bin/keyring get services/api/db/password --raw
./bin/keyring ls / --long
```

Run `make smoke` instead and it does all of that for you, against the built
binaries, and exits non-zero if any of 40 assertions disagrees.

---

## Concepts

### Paths

Secrets live at hierarchical paths, like file paths:

```
/services/api/db/password
/services/api/tls/tls.crt
/team-a/deploy/token
```

Rules are **strict and reject rather than repair**:

| Rule | Example rejected |
|---|---|
| must start with `/` | `services/api` |
| must not end with `/` | `/services/api/` |
| no `//` | `/services//api` |
| no `.` or `..` segments | `/services/../etc` |
| ASCII letters, digits, `. _ - @ + :` only | `/services/api pword` |
| ≤ 512 chars, ≤ 32 segments, ≤ 128 per segment | — |

The obvious convenience — collapsing `//`, stripping a trailing slash,
resolving `..` — would make the string a user typed and the string the ACL is
checked against **two different things**. An ACL reading `/services/api` must
not be bypassable by writing `/services//api`. So it isn't; the request is
rejected with a message naming the rule.

The same rules are enforced client-side by `keyring`, so a traversal attempt
fails as a **usage error (exit 2)** in the shell that typed it, before any
request is made.

### Grants

An administrator assigns a user grants of the form
`<prefix>:<modes>`, where modes is `read`, `write`, or both:

```sh
keyring users grant alice --grant /team-a:read,write
keyring users grant alice --grant /services/api:read    # read-only
keyring users grant bob   --grant /:read               # everything, no writes
```

* A grant covers a prefix and everything under it: `/team-a` covers
  `/team-a/deploy/token`.
* Overlapping grants take the **most specific prefix** — `/services/api:read`
  beats `/services:write` for a path under `/services/api`.
* Administrators implicitly hold `/:read,write`.
* A denial message **names the deciding grant**, so the fix is one line.

### Roles

| Role | Can do |
|---|---|
| `admin` | everything: users, grants, audit, all secrets |
| `user` | only what their grants allow |

---

## `keyring` — the CLI

```
keyring <command> [flags]

Sessions:
  login      authenticate and store a session
  logout     revoke the stored session
  whoami     who am I, and what am I granted
  status     server health and this client's configuration
  keygen     generate a master encryption key
  certgen    generate a self-signed certificate

Secrets:
  set        save a secret at a path
  get        fetch a secret by path
  rm         delete a secret by path
  ls         list the secrets you can see

Administration:
  users      list, create, inspect and remove users
  audit      the access log: who did what, to which path
```

### Common flags

| Flag | Effect |
|---|---|
| `--json` | machine-readable output, for scripts |
| `--server URL` | override the stored server |
| `--no-color` | never colorize (`NO_COLOR=1` also works) |
| `--version` | print the version |

Per-command:

* `get --raw` — the value only, with **no trailing newline**
* `get --field value` — one field of a JSON document (metadata field, or, falling through to the stored value when that holds a JSON object, one of its keys)
* `set --file ./pwd.txt` — read from a file instead of stdin
* `set --force` — overwrite an existing path
* `ls --long` — version, key id and note
* `rm --if-exists` — exit `0` when the path is already gone
* `audit --denied` / `--actor name` / `-f` — filter, or follow

**Short flag aliases.** Every long flag has a short alias:

| Long | Short | Long | Short | Long | Short |
|---|---|---|---|---|---|
| `--json` | `-j` | `--no-color` | `-C` | `--server` | `-s` (login) |
| `--user` | `-u` | `--password` | `-p` | `--wait` | `-w` |
| `--keep-server` | `-k` | `--raw` | `-r` | `--field` | `-f` |
| `--value` | `-v` | `--file` | `-i` | `--note` | `-n` |
| `--force` | `-y` | `--username` | `-u` | `--role` | `-r` |
| `--new-password` | `-p` | `--enable` | `-e` | `--disable` | `-d` |
| `--if-exists` | `-e` | `--prefix` | `-P` | `--recursive` | `-r` |
| `--actor` | `-a` | `--denied` | `-d` | `--limit` | `-l` |
| `--out` | `-o` | `--env` | `-e` | `--key-id` | `-k` |

Context-dependent collisions: `-f` is `--field` in `set`/`get` but `--force` in `rm`/`users delete`; `-r` is `--raw` in `get`, `--recursive` in `ls`, `--role` in `users create/update`; `-p` is `--password` in `login`/`set`, `--new-password` in `users update`; `-e` is `--env` in `keygen`, `--enable` in `users update`, `--if-exists` in `rm`; `-d` is `--denied` in `audit`, `--disable` in `users update`.

**Certificate generation.** `keyring certgen` creates a self-signed certificate with optional SANs and stores it as a bundle:

```sh
# Wildcard cert with SANs, stored in Coffer
keyring certgen --cn *.example.com --dns *.example.com --dns example.com --days 365 --store /prod/tls/wildcard

# With IP SANs, written to files
keyring certgen --cn api.example.com --dns api.example.com --ip 10.0.0.1 --out-cert cert.pem --out-key key.pem

# Signed by a CA (the CA cert+key are read locally, never sent to the server)
keyring certgen --cn *.example.com --ca-cert ca.pem --ca-key ca.key --store /prod/tls/leaf
```

The private key is generated locally and never leaves the machine. Only the resulting PEM bundle is sent to the server.

**What kinds of secrets can Coffer store?** The value model is deliberately simple — one string per path, optionally a JSON object of named fields — which covers:

| Type | How | Example |
|---|---|---|
| Plain text / config | `set --value` or stdin | `keyring set /prod/app/config --value 'debug=true'` |
| JSON config | `set --value` with JSON | `keyring set /prod/app/config --value '{"debug":true,"port":8080}'` |
| Username + password | `set --username --password` | `keyring set /prod/db --username app --password 'secret'` |
| PEM bundle (cert+key+ca) | `set --field` | `keyring set /prod/tls --field cert=c.pem --field key=k.pem` |
| Self-signed cert | `certgen --store` | `keyring certgen --cn *.example.com --dns *.example.com --store /prod/tls/wildcard` |
| API token / opaque | `set --value` or stdin | `printf 'tok' \| keyring set /prod/api-token` |
| Connection string | `set --value` | `keyring set /prod/db_url --value 'postgres://...'` |
| SSH key | `set --file` | `keyring set /prod/ssh/id_rsa --file ~/.ssh/id_rsa` |
| Binary / base64 | `set --value` with base64 | `keyring set /prod/blob --value "$(base64 < file.bin)"` |

The audit log records the path and outcome, never the value — so any of
these are safe to fetch in scripts without leaking into logs.

**Optional-field secrets.** A path stores one value, but that value can be a
small JSON object of named pieces, so one secret can carry a certificate
bundle or a user credential without several paths:

```sh
# cert, key and ca all stored under one path — any subset, each optional
keyring set /services/tls/server \
  --field cert=./fullchain.pem \
  --field key=./privkey.pem \
  --field ca=./ca.pem

keyring get /services/tls/server --raw         # the whole JSON bundle
keyring get /services/tls/server --field cert  # one piece, no siblings

# user credentials, same bundle shape with dedicated flags:
keyring set /services/app/db-admin \
  --username dbadmin \
  --password 'correct-horse-battery-staple'
keyring get /services/app/db-admin --field username
```

`set --field` and `--username`/`--password` are mutually exclusive with
`--value`/`--file`/stdin — exactly one source per secret.

### Environment

| Variable | Meaning |
|---|---|
| `COFFER_SERVER` | server URL (overrides the config file) |
| `COFFER_TOKEN` | bearer token, instead of logging in |
| `COFFER_USERNAME` / `COFFER_PASSWORD` | for `login`, skipping the prompt |
| `COFFER_CONFIG` | config file path |
| `COFFER_JSON=1` | same as `--json` |
| `COFFER_INSECURE=1` | skip TLS verification (lab/self-signed only) |
| `NO_COLOR=1` | same as `--no-color` |

Env overrides always win over the config file, so CI never has to edit one.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | refused — a 403, or the server said no |
| `2` | usage — bad flag, bad path, missing confirmation |

This is what makes `keyring` safe in a pipeline: **`set -e` and the distinction
survives.** A script that should not proceed on a refusal checks `!= 0`; one
that treats "bad argument" and "permission denied" differently checks which.

### Configuration

Stored at `$XDG_CONFIG_HOME/coffer/config.json`
(`~/.config/coffer/config.json`, or `~/Library/Application Support/coffer/`
on macOS) — directory `0700`, file `0600`, because it holds a bearer token.

The CLI **never prompts when stdin is not a terminal.** A script that hangs
waiting for a password is worse than one that fails with a message naming
`COFFER_PASSWORD`.

---

## `cofferd` — the server

```
cofferd                 run the server
cofferd healthcheck     probe a running server and exit 0/1 (for HEALTHCHECK)
cofferd -h | --help     show this help
cofferd -version        print version
```

### Environment

| Variable | Default | Meaning |
|---|---|---|
| `COFFER_LISTEN` | `:8080` | listen address |
| `COFFER_DB_DRIVER` | `sqlite` | `postgres` or `sqlite` |
| `DATABASE_URL` | — | required when the driver is `postgres` |
| `COFFER_SQLITE_PATH` | `./coffer.db` | SQLite file path |
| `COFFER_MASTER_KEY` | — | **required** — base64 of exactly 32 bytes |
| `COFFER_ACTIVE_KEY_ID` | `k1` | id the active key is stored under |
| `COFFER_OLD_KEYS` | — | retired keys, `id=base64,id=base64` — decrypt only |
| `COFFER_TOKEN_TTL` | `12h` | how long a bearer token lives |
| `COFFER_ADMIN_USERNAME` | `admin` | bootstrap admin username |
| `COFFER_ADMIN_PASSWORD` | generated | used **only** when the users table is empty |
| `COFFER_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |

### Endpoints

| Path | Purpose |
|---|---|
| `POST /api/v1/auth/login` | exchange username + password for a bearer token |
| `POST /api/v1/auth/logout` | revoke the presented token |
| `GET /api/v1/auth/me` | identity and effective grants |
| `GET`, `PUT`, `DELETE /api/v1/secrets/<path>` | read, write, delete |
| `GET /api/v1/secrets?prefix=/` | list |
| `GET`, `POST /api/v1/users`, `PATCH`, `DELETE` on `/api/v1/users/{name}` | administration |
| `GET /api/v1/audit` | the access log |
| `GET /healthz` | liveness — **does not touch the database** |
| `GET /readyz` | readiness — **pings the database** |

Two probes, not one, and the difference matters: a Postgres blip must **drain
traffic, not restart pods**. Restarting cannot fix an unreachable database,
and it takes down a process that would have recovered the moment the database
returned.

### Healthcheck

The container image is built on `scratch` — no shell, no curl. Its
`HEALTHCHECK` runs `/cofferd healthcheck`, the binary probing itself:

```sh
COFFER_HEALTH_URL=http://127.0.0.1:8080/healthz cofferd healthcheck
```

Exits `0` on a 2xx, `1` otherwise. `COFFER_LISTEN` is used to derive the URL
when `COFFER_HEALTH_URL` is unset.

---

## How secrets are stored

**Envelope encryption**, AES-256-GCM at both layers:

```
master key ──wraps──► per-secret DEK ──encrypts──► payload
```

Each secret gets its own random 32-byte data encryption key (DEK). The DEK is
wrapped with one of the server's master keys; the payload is encrypted with
the DEK. The database stores:

```sql
wrapped_dek   -- 60 bytes: nonce + wrapped DEK + GCM tag
nonce         -- 12 bytes
ciphertext    -- payload
key_id        -- which master key wrapped this DEK
path          -- the path, also as AAD
```

Consequences worth knowing:

* **A stolen database alone is useless.** Ciphertext plus a wrapped DEK and
  no master key is a file of random bytes.
* **Rotation is cheap.** Changing the master key rewraps ~60 bytes per row
  instead of re-encrypting every payload — `Ring.Rewrap` does exactly that.
* **The path is authenticated.** Both GCM invocations take the path as
  additional authenticated data (AAD), so a ciphertext moved to a different
  path fails to open. An attacker with write access to the database cannot
  swap `/public/key` under `/private/key` and have a client happily decrypt
  it into the wrong slot.

The master key is **never stored** — it arrives by environment variable at
process start. Back it up somewhere that is not this repository: losing it
makes every stored secret permanently unreadable, and there is no recovery
path, because a recovery path would be a second place the key is kept.

### Key rotation

```sh
NEW=$(keyring keygen)
# 1. restart with the new key active and the old one retired
export COFFER_ACTIVE_KEY_ID=k2
export COFFER_MASTER_KEY="$NEW"
export COFFER_OLD_KEYS="k1=$OLD"
# 2. the server rewraps every row under k2 on its next boot / admin call
# 3. once every row reads key_id=k2, drop k1 from COFFER_OLD_KEYS
```

`old` keys stay configured for **reading only** — they can decrypt, never
encrypt.

---

## The security model

Passwords are hashed with **Argon2id** (64 MiB, tuned parameters), minimum 12
characters.

NIST SP 800-63B is followed: **no composition rules.** A rule like "one upper,
one lower, one digit, one symbol" produces `Password1!` and pushes users
toward the passwords it was meant to prevent. What is enforced instead:

* a **whole-password blocklist** — `password`, `123456`, `correcthorsebatterystaple`,
  and a few hundred others, normalized so `P@ssw0rd` is caught as `password`;
* **structural checks** — a password that is all digits, or contains a
  monotonic digit run of six or more (`123456`, `987654`), is refused;
* **repeated-unit detection** — `abcabcabc` is refused, because it is one
  unit repeated rather than a passphrase.

**Tokens** are random, stored as a **SHA-256 hash** (a bearer token is
already high-entropy, so a slow KDF would cost time without adding much), and
**timing-equalized** on comparison — login does not leak, through response
time, whether a username exists.

Other properties:

* **No plaintext in the audit log.** The path is always recorded; the value
  never. `keyring audit` is safe to pipe anywhere.
* **Last-enabled-admin guard** — deleting or disabling the final enabled
  administrator returns `409`, so a bad script cannot lock you out of your
  own server.
* **Password change and disable revoke tokens** immediately.
* **Bootstrap admin only when `CountUsers == 0`** — a stale
  `COFFER_ADMIN_PASSWORD` cannot reset an existing account.
* **`pathGuard` runs outside Go's `ServeMux`** — ServeMux issues `307`
  redirects for unclean paths, which would turn a rejection into a redirect
  an attacker controls the target of.
* **`readOnlyRootFilesystem: true`** in the deployment — with
  `COFFER_DB_DRIVER=postgres` nothing is written at runtime.

### Tenant isolation: grants, not accounts

Coffer is **not** multi-tenant in the SaaS sense of per-customer accounts on
separate data sets. Every user shares one path tree (`/alice/...`,
`/bob/...`), and access control is a per-user set of **prefix grants**:
`alice` with `/alice:read,write` cannot read, write, delete or list any path
outside `/alice`. Server-side — `authorize` runs on every path-bearing
handler, so a guessed path is still a denied one, and the audit log records
even denied attempts. Listings are intersected with the caller's grants in
SQL, never "fetch everything, filter in the UI". Only `admin` accounts
bypass grants, and user management and the audit log itself are
admin-only.

If you need stronger isolation (separate databases, separate master keys
per team, no shared path tree at all), run two `cofferd` instances — one
instance cannot model that by design.

---

## Deploying

See **[`ci/README.md`](ci/README.md)** for the full pipeline: one-time setup,
what CI needs from the repository, why there is no migration Job, what the
manifest produces, ArgoCD, and a troubleshooting list.

The short version:

```
push ──▶ build ──▶ image ──▶ deploy ──▶ rahulkj/deployment-manifests ──▶ ArgoCD
         fmt       multi-    render      vm/ and pi/ manifests
         vet       arch      validate
         test      push      commit
         race      verify
         smoke
```

### Provisioning the database

Coffer needs a Postgres database, and there is no superuser credential in
this repository — deliberately. A secrets store whose database can be created
by a CI token is a secrets store whose database can be read by a CI token.

```sql
CREATE USER coffer WITH PASSWORD 'change-me';
CREATE DATABASE coffer OWNER coffer;
```

```sh
export DATABASE_URL='postgres://coffer:change-me@db-host:5432/coffer?sslmode=require'
```

`sslmode=require` unless the database is inside the cluster with its own CA —
an unencrypted connection sends every token and every key-derivation input
over the network in the clear.

### Building

```sh
make build-image IMAGE=harbor.cloudlab.rocks/public/coffer:local
make image-inspect IMAGE=harbor.cloudlab.rocks/public/coffer:local
```

The image ships both binaries (`/cofferd`, `/keyring`), runs as
`65532:65532`, and is built for `linux/amd64` **and** `linux/arm64`.

---

## Development

```sh
make check     # fmt + vet + test — what CI runs
make race      # the same tests under the race detector
make smoke     # boot a server, drive the CLI, 40 assertions
make run-sqlite       # no Postgres at all
make dev-up           # local Postgres via docker compose
make render validate  # render the manifest and check it
make help             # every target
```

The race detector is not redundant with `go test ./...`. The server handles
concurrent requests against a shared store and a shared key ring, and a data
race there is a correctness bug that only ever appears under load — the
default run does not detect it.

### Layout

```
cmd/cofferd/          the server: flags, env, healthcheck, usage
cmd/keyring/          the CLI entry point
internal/cli/         command tree, config, HTTP client, rendering
internal/crypto/      envelope encryption — the only place plaintext exists
internal/paths/       path validation and prefix matching
internal/auth/        Argon2id, password policy, token hashing
internal/store/       one SQL layer for Postgres and SQLite
internal/server/      HTTP handlers, authz, bootstrap, audit
ci/                   build-deploy, setup-gh-secrets, smoke, validate-manifest
k8s/                  the manifest template
```

---

## OpenCode skills

Two skills live in `.opencode/skills/` and are loaded automatically when the
task matches:

* **[`coffer`](.opencode/skills/coffer/SKILL.md)** — the server: schema,
  crypto, config, deployment, troubleshooting.
* **[`keyring`](.opencode/skills/keyring/SKILL.md)** — the CLI: command
  reference, exit-code contract, scripting patterns.

For a template of the Coffer-and-keyring pattern in a real shell —
`.envrc` holds pointers, secrets are fetched at source time — see
[`examples/envrc-via-coffer/`](examples/envrc-via-coffer/README.md).

---

## License

See [LICENSE](LICENSE). Source-available with a modification ban; any
derivative work must be released under the same license.
