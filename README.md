# Coffer

![Build & Deploy](https://github.com/rahulkj/coffer/actions/workflows/deploy.yml/badge.svg)
![Stars](https://img.shields.io/github/stars/rahulkj/coffer?style=flat)
![Go Version](https://img.shields.io/github/go-mod/go-version/rahulkj/coffer)
![License](https://img.shields.io/github/license/rahulkj/coffer)
![Release Downloads](https://img.shields.io/github/downloads/rahulkj/coffer/total?style=flat)
![Visitors](https://img.shields.io/github/watchers/rahulkj/coffer?style=flat)

<!-- When the repo goes public, replace the four PRIVATE_REPO badges above with:
![Stars](https://img.shields.io/badge/Stars-PRIVATE_REPO-lightgrey)
![Go Version](https://img.shields.io/badge/Go_Version-PRIVATE_REPO-lightgrey)
![License](https://img.shields.io/badge/License-PRIVATE_REPO-lightgrey)
![Release Downloads](https://img.shields.io/badge/Release_Downloads-PRIVATE_REPO-lightgrey)
![Visitors](https://img.shields.io/badge/Visitors-PRIVATE_REPO-lightgrey)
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

Vault-like in shape, deliberately smaller in scope. What it does —
authenticate, encrypt (post-quantum by default), grant, lease, transit,
audit — it does completely.

---

## Buy me a coffee

Coffer is built and maintained in spare time. If it saves you time, you can
say thanks with a coffee via PayPal — scan the QR code or open the link:

<p align="center">
  <a href="https://www.paypal.com/qrcodes/p2pqrc/7EN6E29H3GNPY">
    <img src="docs/assets/paypal-qr.jpg" width="160" alt="PayPal QR code — buy me a coffee">
  </a>
</p>
<p align="center"><sub><a href="https://www.paypal.com/qrcodes/p2pqrc/7EN6E29H3GNPY">paypal.com/qrcodes/p2pqrc/7EN6E29H3GNPY</a></sub></p>

---

## Contents

- [Install](#install)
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

## Install

### Homebrew

> **Homebrew 7 requires a tap — it no longer installs formulae from a URL.**
> This is a Homebrew change, not a mistake in the command. On Homebrew 7.0.7
> both of these fail:
>
> ```sh
> brew install --formula https://…/Formula/coffer.rb   # treats the URL as a NAME
> # Warning: No available formula with the name "coffer". Did you mean colfer, coder or cifer?
>
> brew install https://…/Formula/coffer.rb             # treated as a tap to create
> # Error: Homebrew requires formulae to be in a tap, rejecting: …
> ```
>
> The first message is the confusing one: it names neither the URL nor this
> repository. Note also that it is `--formula` that turns a URL into a *name*,
> so the flag is wrong on top of the tap requirement.

[`Formula/coffer.rb`](Formula/coffer.rb) is a complete, `brew style`-clean
formula. To install it, put it in a tap and install from there:

```sh
# once
brew tap-new rahulkj/coffer     # creates a repository named homebrew-coffer
cp Formula/coffer.rb "$(brew --repository rahulkj/coffer)/Formula/"
brew install rahulkj/coffer     # the tap name — not a URL

# to keep it in step with a release, replace the file
curl -sL https://raw.githubusercontent.com/rahulkj/coffer/v1.0.0/Formula/coffer.rb \
  -o "$(brew --repository rahulkj/coffer)/Formula/coffer.rb"
```

`brew tap-new` pushes a public repository named `homebrew-coffer` under your
account. To have this repository *be* the tap instead, rename or mirror it —
Homebrew only looks for formulas in a repository called `homebrew-<something>`.

**Homebrew 4 and earlier** (before the tap requirement) did accept a URL:

```sh
brew install https://raw.githubusercontent.com/rahulkj/coffer/v1.0.0/Formula/coffer.rb
```

This installs both binaries: **`keyring`**, the CLI, and **`cofferd`**, the
server. If you only want the CLI, ignore `cofferd` — `brew` puts both on your
`PATH` and nothing else changes.

> **A private repository is a second, independent blocker.** GitHub returns
> `404` for an unauthenticated request to a private repo — for the formula and
> for the tarballs alike — and the body is the nine-byte string `Not Found`.
> Homebrew does not authenticate, so even a correct tap would fail to fetch.
> **Making this repository public is what makes any of the above work**, and
> until then [Direct download](#direct-download) is the install that does.

Pointing `brew` at a URL rather than using a tap is deliberate. A tap is a
second repository that has to be kept in step with this one, and the failure
mode of a stale tap is a formula that quietly installs an old binary — which
for a tool whose job is fetching credentials is not a small thing.

To get a plain `brew install coffer`, create a tap that points at the same
formula:

```sh
brew tap-new rahulkj/coffer        # in a repository named homebrew-coffer
brew install rahulkj/coffer
```

<details>
<summary>About the checksums in the formula</summary>

[`Formula/coffer.rb`](Formula/coffer.rb) pins a `sha256` for each platform's
tarball. That checksum is meaningful because the release artifacts are
**reproducible**: `make dist` on any machine produces the same bytes CI did,
since `ci/release` fixes the archive's timestamp, ownership and member order
and builds with `-trimpath -buildvcs=false`. A checksum mismatch therefore
means the artifact is not the one the formula describes — Homebrew refusing to
install something unexpected, which is the correct outcome and a loud one.

To rebuild the artifacts locally and compare them with the published ones:

```sh
make dist VERSION=v1.0.0
diff <(sort dist/SHA256SUMS) <(curl -sL \
  https://github.com/rahulkj/coffer/releases/download/v1.0.0/SHA256SUMS | sort)
```

The one input the reproducibility cannot absorb is the Go toolchain itself: a
different patch release can produce different bytes. That is why the formula
downloads the published tarball rather than building from source.

</details>

### Direct download

Every release publishes four tarballs — `darwin_arm64`, `darwin_amd64`,
`linux_arm64`, `linux_amd64` — each containing `keyring` and `cofferd`, plus a
`SHA256SUMS` file and release notes listing every digest inline.

> **This repository is private, so `curl` cannot fetch these either.**
> GitHub returns `404` for an unauthenticated request to a private
> repository — and the body is the nine-byte string `Not Found`, which is easy
> to mistake for a corrupt download. Use `gh`, which authenticates:
>
> ```sh
> gh release download v1.0.0 \
>   --pattern coffer_1.0.0_darwin_arm64.tar.gz --pattern SHA256SUMS
> shasum -a 256 -c SHA256SUMS --ignore-missing     # prints: OK
> tar xzf coffer_1.0.0_darwin_arm64.tar.gz
> sudo install -m 0755 coffer_1.0.0_darwin_arm64/keyring /usr/local/bin/
> sudo install -m 0755 coffer_1.0.0_darwin_arm64/cofferd  /usr/local/bin/
> ```
>
> Every other command on this page works unchanged once the repository is
> public.

```sh
VERSION=v1.0.0
PLATFORM=darwin_arm64        # or darwin_amd64, linux_arm64, linux_amd64
BASE="https://github.com/rahulkj/coffer/releases/download/$VERSION"
TARBALL="coffer_${VERSION#v}_$PLATFORM"

curl -sLO "$BASE/$TARBALL.tar.gz"
curl -sLO "$BASE/SHA256SUMS"

# verify BEFORE extracting: this file is a set of credentials
shasum -a 256 -c SHA256SUMS --ignore-missing    # sha256sum -c on Linux

tar xzf "$TARBALL.tar.gz"
sudo install -m 0755 "$TARBALL/keyring" /usr/local/bin/
sudo install -m 0755 "$TARBALL/cofferd"  /usr/local/bin/
```

### From source

```sh
git clone https://github.com/rahulkj/coffer && cd coffer
make build                        # ./bin/cofferd and ./bin/keyring
make install                      # keyring only, into $(go env GOPATH)/bin
PREFIX=/usr/local make install    # or somewhere else
```

`make install` installs only `keyring`, because that is the one you want as a
command. Use `make build` and copy both yourself if you are running your own
server.

### Check what you installed

```sh
keyring --version      # a release reports v1.0.0; a local build reports a commit, or "dev"
cofferd -version
keyring passgen        # works with no server, no session and no network
```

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

Then, from another shell — log in, pick a namespace, and work inside it
with short relative paths (the first path segment is the namespace;
`namespace use` is a local working-folder choice, stored in your config):

```sh
export COFFER_SERVER=http://127.0.0.1:8080
./bin/keyring login --user admin
./bin/keyring namespace create prod --use   # relative paths now land under /prod/

printf 'hunter2-but-longer' | ./bin/keyring set db/password
./bin/keyring get db/password --raw
./bin/keyring ls --long
```

Absolute paths (`/prod/db/password`) always mean exactly what they say,
namespace or not. For automation, mint a token scoped to the namespace
you are in (`keyring tokens create --name ci --mode read --ttl 720h`,
shown once) and run CI with `COFFER_TOKEN` — see
[Namespaces and API tokens](#namespaces-and-api-tokens).

Run `make smoke` instead and it does all of that for you, against the built
binaries, and exits non-zero if any assertion disagrees.

---

## Concepts

### Paths

Secrets live at hierarchical paths, like file paths:

```
/services/api/db/password
/services/api/tls/tls.crt
/team_a/deploy/token
```

Rules are **strict and reject rather than repair**:

| Rule | Example rejected |
|---|---|
| must start with `/` | `services/api` |
| must not end with `/` | `/services/api/` |
| no `//` | `/services//api` |
| no `.` or `..` segments | `/services/../etc` |
| ASCII letters, digits, `.` and `_` only | `/services/api pword` |
| ≤ 512 chars, ≤ 32 segments, ≤ 128 per segment | — |

The alphabet is letters, digits, `.` and `_` — and nothing else. That is
narrower than it needs to be for spelling, and it buys three things:

* **`:` is gone**, and a grant is written `<prefix>:<modes>`. With a colon
  allowed inside a prefix, `/a:b:read` had two readings; now it has one.
* **`-`, `@` and `+` are gone.** Each means something different in a different
  context — a flag, a TOML table header, a `+` some tools decode to a space in
  a query string — and a path segment has to be the same token in a shell, a
  YAML key and a URL path component.
* **`escapePath` is now the identity on a valid path.** All four characters
  are unreserved in RFC 3986, so nothing you can type is rewritten on the way
  out. A stolen row cannot be "renamed in place" to a different path.

`.` survives because a secret whose name ends in an extension is a real thing —
`/services/tls/tls.crt` — and `_` is the one character allowed to join words
inside a segment, since a slash already separates hierarchy.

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
keyring users grant alice --grant /team_a:read,write
keyring users grant alice --grant /services/api:read    # read-only
keyring users grant bob   --grant /:read               # everything, no writes
```

* A grant covers a prefix and everything under it: `/team_a` covers
  `/team_a/deploy/token`.
* Overlapping grants take the **most specific prefix** — `/services/api:read`
  beats `/services:write` for a path under `/services/api`.
* Administrators implicitly hold `/:read,write`.
* A denial message **names the deciding grant**, so the fix is one line.

### Roles

| Role | Can do |
|---|---|
| `admin` | everything: users, grants, audit, all secrets |
| `user` | what their grants allow, plus their private `/users/<name>` home |

Every non-admin has an implicit read/write grant on `/users/<username>` (or
`/users/<user-id>` for a username that is not a valid path segment). It is
their namespace alone; no other non-admin can see it. `keyring whoami` shows
it, and `COFFER_PERSONAL_NAMESPACE=false` disables it.

---

## `keyring` — the CLI

```
keyring <command> [flags]

Sessions:
  login      authenticate and store a session
  logout     revoke the stored session
  whoami     who am I, and what am I granted
  status     server health and this client's configuration
  metrics    print the server's Prometheus metrics
  tokens     create and manage named API tokens for this account
  keygen     generate a master encryption key
  passgen    generate a password or a token
  certgen    generate a self-signed certificate
  completion print a shell completion script (bash, zsh or fish)

Secrets:
  namespace  work in a namespace: list, create, use, members
  set        save a secret at a path
  get        fetch a secret by path
  rm         delete a secret by path
  ls         list the secrets you can see
  find       print the paths that match
  rotate     replace the value at an existing path
  restore    write an earlier version back as a new version
  exec       run a command with secrets in its environment
  transit    encrypt/decrypt/sign with keys that never leave the server
  database   dynamic database credentials (ephemeral leased roles)
  leases     list, renew and revoke credential leases
  export     write every secret you can read to one document
  import     write a document's secrets into the store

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
* `get --field value` / `get --key value` — one field of a JSON document or a
  typed credential (metadata field first, then the stored value's own fields)
* `get --quiet` — the value only, with no metadata footer
* `get --versions N` — the last `N` versions, newest first
* `set --type TYPE` — store a typed credential (`database`, `certificate`,
  `s3`, `ssh`, …); see [Typed credentials](#typed-credentials)
* `set --file ./pwd.txt` — read from a file instead of stdin
* `set --force` — overwrite an existing path
* `set --generate` — generate the value instead of supplying one, and print it
* `ls --long` — version, key id and note
* `ls --type TYPE` / `find --type TYPE` — only secrets of one type
* `rm --if-exists` — exit `0` when the path is already gone
* `audit --denied` / `--actor name` / `-f` — filter, or follow

**Short flag aliases.** Every long flag on the session and secret commands has
a short alias. `passgen`, `rotate`, `certgen` and `export`/`import` carry only
the aliases a script actually types — `-L` (length), `-y` (force), `-u`,
`-n`, `-o`, `-i`, `-P` — and leave the rest long-form.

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
| `--length` | `-L` | `--key` | `-k` | `--type` | `-t` |
| `--quiet` | `-q` | | | | |

Context-dependent collisions: `-f` is `--field` in `set`/`get` but `--force` in `rm`/`users delete`; `-r` is `--raw` in `get`, `--recursive` in `ls`, `--role` in `users create/update`; `-p` is `--password` in `login`/`set`, `--new-password` in `users update`; `-e` is `--env` in `keygen`, `--enable` in `users update`, `--if-exists` in `rm`; `-d` is `--denied` in `audit`, `--disable` in `users update`; `-k` is `--key` in `get`, `--keep-server` in `logout`, `--key-id` in `keygen`.

`--url` is a global alias for `--server` only **before** the sub-command.
After it, `--url` belongs to the command, because `set --type database --url
postgres://…` is a database URL. Use `--server` anywhere for the server URL.

### Generating passwords and tokens

`keyring passgen` mints a password. It works with **no server, no session and
no network**, because that is the situation you reach for it in:

```sh
keyring passgen                              # 24 chars, printed
keyring passgen --length 64 --alphabet hex   # for a field that must be hex
keyring passgen --alphabet alnum --symbols   # add punctuation
```

| Flag | Effect |
|---|---|
| `--length N` / `-L` | how many characters — 12 to 1024, default 24 |
| `--alphabet A` | `readable` (default), `alnum`, `hex`, `base64` |
| `--symbols` | add `-_=+.@`; refused with `hex`, which would stop being hex |
| `--store PATH` | store it (see below) |
| `--username U` | store as a `username`+`password` bundle |
| `--show` | print the value once |
| `--local` | generate here and `PUT` it, instead of asking the server |
| `--force` | replace an existing value without asking |

**The server mints by default.** `passgen --store` asks `cofferd` to generate
the value, and the value is **never sent over the wire and never returned**
unless you pass `--show`:

```sh
# the token is created inside the server. Nobody — including you — ever sees it.
keyring passgen --store /tokens/api

# ...and read it back when you genuinely need to
keyring get /tokens/api --raw
```

That is the whole reason the endpoint exists. Every copy of a credential is a
copy that has to be rotated when it leaks, and a token minted for a service
should never be readable by the person who minted it. `--local` is the escape
hatch for minting something you intend to read, and for minting while the
generate endpoint is unreachable.

**A value with no username is stored as a bare password**, not as a JSON
bundle. An API token, a webhook signing secret, a shared secret for something
that authenticates by possession alone — none of those has a username, and
forcing each into `{"username": "", "password": …}` would mean every consumer
has to unwrap JSON to reach the value. `keyring set /tokens/api --password X`
does the same thing by hand.

```sh
# the same three ways to store a bare password
keyring passgen --store /tokens/api
keyring set /tokens/api --generate --length 64
keyring set /tokens/api --password "$SOME_VALUE"
```

With a username, it is a bundle, and you read the pieces back individually:

```sh
keyring passgen --store /prod/db --username app --length 40
keyring get /prod/db --field username      # app
keyring get /prod/db --field password
```

### Rotating

`keyring rotate <path>` replaces the value at an existing path and **leaves
everything else standing** — the note, the bundle shape, and for a certificate
its subject, SANs, key algorithm and validity period.

```sh
keyring rotate /tokens/api --show                 # new password, same path
keyring rotate /tokens/api --length 64
keyring rotate /prod/db --local                   # new password, username kept
keyring rotate /prod/tls/wildcard                 # re-issue the stored certificate
keyring rotate /prod/tls/wildcard --days 90       # ...with a different validity
keyring rotate /prod/tls/leaf --ca-path /prod/tls/ca   # re-sign with a CA in Coffer
```

* It **refuses a path that does not exist** — creating one by typo is how you
  end up with two credentials and use neither.
* A `username`+`password` bundle needs `--local`. The server replaces a whole
  value and cannot be asked to keep the other fields, so rotating a bundle
  there would discard your username; the CLI refuses rather than doing it.
* A certificate rotation reads the stored certificate and re-issues from it, so
  you do not have to remember what you issued. A **new private key** every
  time — otherwise the rotation does nothing for whoever has the old one.
* A certificate bundle carrying a `ca` field cannot be re-signed without that
  CA's key, so it needs `--ca-path` or `--ca-cert`/`--ca-key`. It refuses
  rather than quietly self-signing something that chains to nothing.
* `--dns` **replaces** the SAN list rather than adding to it, so a hostname can
  actually be removed.

**Certificate generation.** `keyring certgen` creates a self-signed certificate with optional SANs and stores it as a bundle:

```sh
# Wildcard cert with SANs, stored in Coffer
keyring certgen --cn *.example.com --dns *.example.com --dns example.com --days 365 --store /prod/tls/wildcard

# With IP SANs, written to files
keyring certgen --cn api.example.com --dns api.example.com --ip 10.0.0.1 --out-cert cert.pem --out-key key.pem

# Signed by a CA in files (the CA cert+key are read locally, never sent to the server)
keyring certgen --cn *.example.com --ca-cert ca.pem --ca-key ca.key --store /prod/tls/leaf

# ...or signed by a CA that lives in Coffer itself, so its key never leaves
keyring certgen --cn api.example.com --ca-path /prod/tls/ca --store /prod/tls/leaf
```

The private key is generated locally and never leaves the machine. Only the resulting PEM bundle is sent to the server. A self-signed cert carries `KeyUsageCertSign`, so `certgen` can also make the CA the others are signed by.

### Namespaces and API tokens

A **namespace** is the first segment of a path, registered server-side as
a tenant: `/prod/db/password` lives in namespace `prod`. Namespaces are
flat (one segment; `users` is reserved for personal homes) and add a
*membership* gate in front of grants — a registered namespace refuses
non-members, `reader` members cannot write, and a namespace can be
disabled whole. An unregistered first segment keeps the grant-only
behaviour, and a namespace crystallises on first write or from existing
grants, so `users grant alice --grant /prod:read,write` is enough to
start; `keyring namespace create prod` names a tenant deliberately, with
the creator as its first administrator.

```sh
keyring namespace create prod --use     # registers it and makes it current
keyring namespace use prod              # local only: relative paths resolve under /prod/
keyring get db/password --raw           # → /prod/db/password
keyring --namespace stage get db/password --raw
keyring namespace members add prod alice --role writer
keyring namespace list
```

Resolution order is `--namespace` (before the sub-command) >
`COFFER_NAMESPACE` > the stored current namespace > legacy
root-relative. Absolute paths are never rewritten. `namespace use none`
clears it, `use -` goes back. Disable the server gate with
`COFFER_NAMESPACES=false`.

A **named API token** is the credential a service runs on. It
authenticates as its creator, confined to one namespace and a mode, and
it can never administer anything or mint further tokens:

```sh
keyring tokens create --name ci-deploy --namespace prod --mode read --ttl 720h
keyring tokens create --name ci-deploy --namespace prod      # default: read, never expires
keyring tokens create --name ci --namespace prod --ttl 1y    # 24h, 7d, 52w, 1y, 5y… or never/unlimited
keyring tokens list --never
keyring tokens revoke ci-deploy
COFFER_TOKEN=<value> keyring get db/password --raw
```

The value is shown **once** (stdout, like `get --raw`; `--out` writes it
0600 instead). Only its hash is stored. Login sessions are unchanged —
they still live for `COFFER_TOKEN_TTL` — because a laptop session token
that never expires would quietly defeat the password. Operators who
disagree with forever tokens can refuse them
(`COFFER_ALLOW_NEVER_TOKENS=false`) or cap finite ones
(`COFFER_TOKEN_MAX_TTL=8760h`); `keyring tokens list --never` and the
`coffer_tokens_never_expiring` metric keep the ones that exist visible.

### Transit, leases, and dynamic credentials

**Transit** is encrypt/sign-as-a-service: keys live server-side (sealed
in a dedicated table no secrets route can read), and applications ask
Coffer to transform data instead of holding keys themselves. Keys are
versioned (`v2:<base64>` ciphertexts); rotation appends a version and
old versions keep decrypting.

```sh
keyring transit create /transit/prod/deploy-key --type aes
printf 'payload' | keyring transit encrypt /transit/prod/deploy-key
keyring transit decrypt /transit/prod/deploy-key --ciphertext 'v1:…'
keyring transit create /transit/prod/signing --type ed25519
keyring transit sign /transit/prod/signing --message 'release-1.3.0'
keyring transit verify /transit/prod/signing --message 'release-1.3.0' --signature 'v1:…'
keyring transit rotate /transit/prod/deploy-key
```

Encrypt/sign need write; decrypt/verify need read — each is audited
(`transit.*`). Symmetric transit encryption is AES-256-GCM; signatures
are Ed25519 (classical today — see the PQ note under
[How secrets are stored](#how-secrets-are-stored)).

**Leases** give any credential a lifecycle. Static secrets take a TTL
at write time and answer `410` after it; renew/revoke act without
rewriting values:

```sh
printf 'x' | keyring set db/password --ttl 720h
keyring leases list
keyring leases renew <lease-id> --ttl 24h
keyring leases revoke <lease-id> --force
```

**Dynamic credentials** mint an ephemeral Postgres role per issuance,
stored as a leased secret at your path; expiry or revoke drops the role
and deletes the secret. Requires an admin connection
(`COFFER_DYNAMIC_PG_ADMIN_URL` — treat it like a master key; the feature
is off without it):

```sh
DBPASS=$(keyring database creds db/app --ttl 1h 2>/dev/null)   # username on stderr, expiry in the lease
keyring get db/app --field username
keyring leases revoke <lease-id> --force   # role dropped, secret deleted
```

A sweeper enforces expiries every 30s; the role's `VALID UNTIL` is the
backstop while the server is down. Audit entries can optionally stream
to a SIEM via `COFFER_AUDIT_WEBHOOK_URL` (async best-effort POSTs; the
database log remains the system of record).

### Backup and restore: `export` and `import`

`export` writes every secret you can read into one JSON or YAML document.
`import` reads one back. It is the highest-risk command in the CLI, and it is
deliberately awkward about it:

```sh
keyring export --out backup.json --force                  # 0600, plaintext
keyring export /team_a --format yaml --out team_a.yaml --force
keyring export --force > all-secrets.json                  # stdout, for a pipe
```

* It **never runs implicitly** — there is no `ls --values`, no `get --all`.
* It **confirms, naming how many secrets are about to leave**, and refuses
  rather than guessing when there is no terminal to ask.
* A file written by `--out` is **0600**, re-applied even over an existing file.
* It only ever exports **what your grants already let you read**. A user
  granted on `/team_a` exports `/team_a`, and nothing else.

```json
{
  "version": 2,
  "exported_at": "2026-10-05T04:50:38Z",
  "server": "https://coffer.example.com",
  "count": 3,
  "secrets": [
    { "path": "/tokens/api", "type": "password", "value": "…", "note": "ingest token" }
  ]
}
```

The document holds exactly the four things a `set` can write — `path`,
`type`, `value`, `note` — and not the version, key id or timestamps, which are
the server's to assign. Two exports of an unchanged store are byte-identical,
so a backup is diffable and a diff means something. A version-1 document
(written before types) is still accepted: its entries arrive untyped and the
server infers each one's shape.

Import is the restore:

```sh
keyring import --file backup.json --dry-run      # what would change
keyring import --file backup.json --force        # do it
cat backup.yaml | keyring import --force        # a pipe, for CI
```

* `--dry-run` reports every path it would create or replace and writes nothing.
* The document is **validated in full before any of it is written**: a bad path,
  a duplicate, an unknown field, or a version this build does not understand
  stops the whole import rather than leaving a store that eleven of twelve
  entries describe.
* The encoding is **detected from the content**, so a `.json` file holding YAML
  is read rather than refused.
* An import is **N ordinary writes**, each authorized by your grants on its own
  path and audited as `secret.write`. There is no server-side bulk mode — that
  would be the same authority with a much larger blast radius.

**Treat an export as a live credential.** It is plaintext, it holds every
secret you could read, and a copy of it is a copy of all of them.

**What kinds of secrets can Coffer store?** The value model is deliberately simple — one string per path, optionally a JSON object of named fields — which covers:

| Type | How | Example |
|---|---|---|
| Plain text / config | `set --value` or stdin | `keyring set /prod/app/config --value 'debug=true'` |
| JSON config | `set --value` with JSON | `keyring set /prod/app/config --value '{"debug":true,"port":8080}'` |
| Username + password | `set --username --password` | `keyring set /prod/db --username app --password 'secret'` |
| **Password only, no username** | **`set --password`** | **`keyring set /tokens/api --password "$TOKEN"`** |
| **Generated password** | **`set --generate`** | **`keyring set /tokens/api --generate --length 64`** |
| **Generated, minted server-side** | **`passgen --store`** | **`keyring passgen --store /tokens/api`** |
| PEM bundle (cert+key+ca) | `set --field` | `keyring set /prod/tls --field cert=c.pem --field key=k.pem` |
| Self-signed cert | `certgen --store` | `keyring certgen --cn *.example.com --dns *.example.com --store /prod/tls/wildcard` |
| **CA-signed cert** | **`certgen --ca-path`** | **`keyring certgen --cn api.example.com --ca-path /prod/tls/ca --store /prod/tls/leaf`** |
| **Rotated cert** | **`rotate`** | **`keyring rotate /prod/tls/leaf --ca-path /prod/tls/ca`** |
| API token / opaque | `set --value` or stdin | `printf 'tok' \| keyring set /prod/api_token` |
| Connection string | `set --value` | `keyring set /prod/db_url --value 'postgres://...'` |
| SSH key | `set --file` | `keyring set /prod/ssh/id_rsa --file ~/.ssh/id_rsa` |
| Binary / base64 | `set --value` with base64 | `keyring set /prod/blob --value "$(base64 < file.bin)"` |
| Typed service credential | `set --type` | `keyring set /prod/db --type database --url postgres://app@db/app --password p` |

The audit log records the path and outcome, never the value — so any of
these are safe to fetch in scripts without leaking into logs.

A type is a **label on the same one-string value model**, not a different
storage format: `--type database` still writes one encrypted string, just one
whose shape the server checked first. See
[Typed credentials](#typed-credentials).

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

### Typed credentials

A type is **metadata, not a second encryption layer**. The value is sealed
exactly as before; the type is a plaintext label that says what shape the
sealed value has, so the server can validate a write and `ls`/`find` can tell
you what a path holds without decrypting it.

```sh
keyring set /prod/db --type database \
  --url 'postgres://app@db:5432/app' --username app --password 'db-pass'
keyring set /prod/registry --type registry \
  --url harbor.example.com --username robot --password "$HARBOR_TOKEN"
keyring set /prod/s3 --type s3 \
  --bucket backups --region eu-west-1 --access-key "$AK" --secret-key "$SK"
keyring set /prod/ssh --type ssh \
  --private-key @~/.ssh/id_ed25519 --public-key @~/.ssh/id_ed25519.pub

keyring get /prod/db --key username          # app
keyring get /prod/db --key password          # db-pass
keyring get /prod/db --raw                   # the whole stored object
keyring ls /prod --type database             # only database credentials
keyring find /prod --type database --quiet   # one path per line, for scripts
```

| Type | Encoding | Fields |
|---|---|---|
| `value` | bare string | `value` |
| `password` | bare string | `password` |
| `user` | object | `username`, `password`, `password_hash` |
| `json` | the document | any top-level key via `--key` |
| `certificate` | object | `cert`, `key`, `ca` |
| `ssh` | object | `private_key`, `public_key`, `public_key_fingerprint`, `comment` |
| `rsa` | object | `private_key`, `public_key`, `public_key_fingerprint` |
| `database` | object | `url`/`host`, `port`, `database`, `driver`, `username`, `password`, `sslmode` |
| `registry` | object | `url`, `username`, `password`, `email` |
| `s3` | object | `bucket`, `endpoint`, `region`, `access_key`, `secret_key`, `session_token` |
| `aws` | object | `access_key`, `secret_key`, `session_token`, `region` |
| `gcp` | object | `project_id`, `client_email`, `private_key`, `region` |
| `azure` | object | `client_id`, `client_secret`, `tenant_id`, `subscription_id` |
| `smtp` | object | `host`, `port`, `username`, `password`, `from` |
| `ldap` | object | `url`, `bind_dn`, `password`, `base_dn` |
| `redis` | object | `url`/`host`, `port`, `username`, `password` |
| `kafka` | object | `brokers`, `username`, `password` |
| `oauth` | object | `client_id`, `client_secret`, `token_url`, `scopes` |
| `webhook` | object | `url`, `secret` |
| `credential` | object | any named fields |

Required fields are checked **before the value is encrypted**, so a
`database` with no password is refused at the door rather than discovered by
a deploy. Aliases are accepted on input and normalized on the way in
(`--field user=app` becomes `username`, `--field certificate=…` becomes
`cert`, `access_key_id` becomes `access_key`).

**`--field` in typed mode** is a literal value, not a file path:

```sh
keyring set /prod/db --type database --host db --password p \
  --field port=5432 --field database=app
keyring set /prod/ssh --type ssh --field private_key=@id_ed25519   # @PATH reads a file
cat key.pem | keyring set /prod/tls --type certificate --field key=@-  # @- reads stdin
keyring set /x --type credential --field note=@@literal             # @@ escapes a literal @
```

Without `--type`, `--field name=path` keeps its original meaning: read each
named file and store one JSON object.

**Generating.** `set --type password --generate` mints a password;
`set --type user --generate --username U` mints one and stores it with the
username. No other type can be generated — a certificate or SSH key needs key
material made on the caller's machine.

**Version history.** Every write records the version it replaced in the same
transaction as the live row:

```sh
keyring get /prod/db --versions 5          # the last five values, newest first
keyring get /prod/db --versions 5 --key password --quiet
```

Deleting a path deletes its history too. A path that predates the type
system is inferred on its first write (`user`, `certificate`, `s3`/`aws`,
`oauth`, `json`, or `value`), and an untyped write still works exactly as it
did before.

### Environment

| Variable | Meaning |
|---|---|
| `COFFER_SERVER` | server URL (overrides the config file) |
| `COFFER_TOKEN` | bearer token, instead of logging in |
| `COFFER_NAMESPACE` | namespace for relative paths (overrides the stored current one) |
| `COFFER_METRICS_TOKEN` | scrape token for `keyring metrics`, instead of a session |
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

Stored at **`$HOME/.coffer/config.json`** — directory `0700`, file `0600`,
because it holds a bearer token. Set `COFFER_CONFIG` to put it elsewhere; env
always wins, and there is deliberately no `--config` flag.

A dotfile in the home directory rather than the platform config directory,
which is one path on every OS. The platform directory is `~/.config` on Linux
and `~/Library/Application Support` on macOS, so the same command and the same
docs would describe a different file on every machine — the wrong property for
the file you have to go and find when a login has not worked. The home
directory is also where the credentials you already have live (`.aws/`,
`.ssh/`, `.netrc`, `.docker/config.json`), so Coffer is discoverable and backs
up with the rest of them.

`keyring status` prints the resolved path, which is the quickest answer to
"why is it not signing in".

> **Upgrading from a build before v1.0.0?** The config was at
> `$XDG_CONFIG_HOME/coffer/config.json` (`~/Library/Application Support/coffer/`
> on macOS). That file is still **read** when the new one is absent, so an
> upgrade does not log you out — but nothing writes there any more. `keyring
> login` once, and the token moves to `~/.coffer/config.json`.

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
| `COFFER_DB_MAX_OPEN_CONNS` | `10` | Postgres pool ceiling per replica; raise only after checking `max_connections` |
| `COFFER_DB_MAX_IDLE_CONNS` | `5` | Postgres idle connections per replica (clamped to max open) |
| `COFFER_DB_CONN_MAX_LIFETIME` | `30m` | recycle pooled connections after this long (`0` = never) |
| `COFFER_DB_CONN_MAX_IDLE_TIME` | `5m` | close idle pooled connections after this long (`0` = never) |
| `COFFER_SQLITE_PATH` | `./coffer.db` | SQLite file path |
| `COFFER_MASTER_KEY` | — | **required** — base64 of exactly 32 bytes |
| `COFFER_ACTIVE_KEY_ID` | `k1` | id the active key is stored under |
| `COFFER_OLD_KEYS` | — | retired keys, `id=base64,id=base64` — decrypt only |
| `COFFER_TOKEN_TTL` | `12h` | how long a login **session** token lives |
| `COFFER_ALLOW_NEVER_TOKENS` | `true` | `false` refuses API tokens that never expire |
| `COFFER_TOKEN_MAX_TTL` | — | longest finite API-token lifetime, e.g. `8760h` or `365d` |
| `COFFER_NAMESPACES` | `true` | `false` turns off namespace membership enforcement |
| `COFFER_DYNAMIC_PG_ADMIN_URL` | — | admin Postgres URL enabling dynamic credentials (treat like a master key) |
| `COFFER_LEASE_MAX_TTL` | `8760h` | longest lease (static TTL secrets + dynamic creds) |
| `COFFER_AUDIT_WEBHOOK_URL` | — | POST every audit entry here as JSON (best-effort async SIEM streaming) |
| `COFFER_ADMIN_USERNAME` | `admin` | bootstrap admin username |
| `COFFER_ADMIN_PASSWORD` | generated | used **only** when the users table is empty |
| `COFFER_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `COFFER_TRUSTED_PROXIES` | — | CIDRs allowed to set `X-Forwarded-For`; unset trusts none |
| `COFFER_METRICS_TOKEN` | — | bearer token accepted by `GET /metrics`; unset = admin session only |
| `COFFER_LOGIN_RATE` | `10` | login attempts per minute per client address |
| `COFFER_PERSONAL_NAMESPACE` | `true` | give every non-admin `/users/<name>` read/write; `false` disables |

### Endpoints

| Path | Purpose |
|---|---|
| `POST /api/v1/auth/login` | exchange username + password for a session token |
| `POST /api/v1/auth/logout` | revoke the presented token |
| `GET /api/v1/auth/me` | identity, effective grants, token kind/scope, memberships |
| `POST /api/v1/auth/tokens` | mint a named, namespace-scoped API token (shown once) |
| `GET /api/v1/auth/tokens[/{id}]` | list/show your tokens (no values exist to show) |
| `DELETE /api/v1/auth/tokens/{id}` | revoke a token by id or name |
| `GET/POST /api/v1/namespaces` | list/register namespaces (create is admin) |
| `GET/PATCH/DELETE /api/v1/namespaces/{ns}` | inspect, disable, or delete a namespace |
| `GET/POST/DELETE /api/v1/namespaces/{ns}/members[/{user}]` | namespace membership |
| `POST /api/v1/transit/{keys,encrypt,decrypt,sign,verify,rotate}` | transit engine (versioned encrypt/sign-as-a-service) |
| `POST /api/v1/database/creds` | issue an ephemeral Postgres role under a lease |
| `GET /api/v1/leases[/{id}]`, `POST …/renew`, `DELETE …/{id}` | lease registry: list, renew, revoke |
| `GET`, `PUT`, `DELETE /api/v1/secrets/<path>` | read, write, delete |
| `GET /api/v1/secrets/<path>?versions=N` | the current value and its last `N` versions |
| `GET /api/v1/secrets?prefix=/&type=database` | list, optionally narrowed to one type |
| `POST /api/v1/secrets/generate` | **mint a password server-side and store it** |
| `GET`, `POST /api/v1/users`, `PATCH`, `DELETE` on `/api/v1/users/{name}` | administration |
| `GET /api/v1/audit` | the access log |
| `GET /healthz` | liveness — **does not touch the database** |
| `GET /readyz` | readiness — **pings the database** |
| `GET /docs` | embedded HTTP API reference (Markdown) |
| `GET /metrics` | Prometheus text; admin session or `COFFER_METRICS_TOKEN` |

Two probes, not one, and the difference matters: a Postgres blip must **drain
traffic, not restart pods**. Restarting cannot fix an unreachable database,
and it takes down a process that would have recovered the moment the database
returned.

### Generating server-side

`POST /api/v1/secrets/generate` takes the **path in the body**, not in the URL.
The obvious REST spelling — `POST /api/v1/secrets/<path>/generate` — wins route
precedence over the wildcard it shares a prefix with, so a secret whose path
is literally `/services/generate` would stop being readable, writable and
deletable. Keeping the verb off the path leaves every path reachable by every
verb.

```jsonc
{
  "path": "/tokens/api",     // required
  "length": 32,              // 12–1024, default 24
  "alphabet": "hex",         // readable | alnum | hex | base64
  "symbols": false,          // add -_=+.@
  "username": "",            // set it and the value is stored as a bundle
  "type": "password",        // password or user only; inferred when absent
  "note": "",                // an existing note is kept when this is empty
  "reveal": false,           // return the value in the response — off by default
  "overwrite": false         // replace an existing value; 409 without it
}
```

Four properties worth knowing:

* **The value is never sent in the request**, and `reveal` is `false` by
  default. The endpoint exists so a token can be minted without it ever
  crossing the network or being seen by whoever asked for it.
* **An existing value is a `409`**, not a silent rotation. A script that
  re-runs `passgen --store` cannot invalidate a live credential by accident.
  The refusal names the current version and who last wrote it.
* **`overwrite` on a path that does not exist is also a `409`** — a command
  that says "replace" must never be the thing that created a credential.
* **A note that is not re-sent is kept.** A generate replaces the value at a
  path; it is not a second `PUT` with a chance to quietly drop the metadata
  describing it.

Only passwords. The server does not generate certificates: a private key
created next to the master key that opens every secret is a private key
created in the worst available place. `type` may be `password` or `user`
(and `user` with a `username`); anything else is refused with an instruction
to create it with `keyring set --type`.

There is **no bulk endpoint** — not for import, not for export. Both are N
ordinary requests, each authorized on its own path and audited as
`secret.write`, so neither is the same authority with a bigger blast radius.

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

**Envelope encryption with post-quantum wrapping by default:**

```
master key ──PQ-hybrid wraps──► per-secret DEK ──AES-256-GCM──► payload
```

Each secret gets its own random 32-byte data encryption key (DEK). The DEK is
wrapped with one of the server's master keys; the payload is encrypted with
the DEK. The wrap is **hybrid ML-KEM-1024 (FIPS 203) + AES-256-GCM**: the DEK
is sealed under `HKDF(sharedSecret ‖ masterKey)`, so opening it requires
breaking ML-KEM-1024 *and* holding the master key — a
harvest-now-decrypt-later adversary with a stolen database and a future
quantum computer still gets nothing without the key. The ML-KEM keypair is
deterministically derived from the master key (HKDF), so operators still hold
exactly one secret. (`/healthz` advertises `pq_wrap: ml-kem-1024-hybrid-v1`.)
The database stores:

```sql
wrapped_dek   -- 1629 bytes PQ hybrid (ML-KEM ct + nonce + wrapped DEK + tag);
              -- 60-byte legacy AES wraps still open and upgrade on rewrap
nonce         -- 12 bytes
ciphertext    -- payload (AES-256-GCM under the DEK: 128-bit PQ security level)
key_id        -- which master key wrapped this DEK
path          -- the path, also as AAD
type          -- plaintext label: value, password, database, certificate, ...
```

The `type` column is metadata only. It is **not** encrypted, and it is not
part of the AAD: it says what shape the sealed payload has so the server can
validate a write and `ls`/`find` can report a path's kind without decrypting
it. A row written before types existed reads back as `value`.

Every write also appends a row to `secret_versions`, in the **same
transaction** as the live row:

```sql
path, version, type, key_id, wrapped_dek, nonce, ciphertext, note, created_at, created_by
```

That table is a history of what each version *was*, not a pointer to the live
row — a rotation replaces the live ciphertext, and a history that followed it
would be a history of nothing. It is read only by an explicit version-history
request (`get --versions N`), so keeping it costs storage and never slows a
normal read. Deleting a path deletes its history, because a version for a path
that no longer exists is a ghost, not a backup.

Consequences worth knowing:

* **A stolen database alone is useless.** Ciphertext plus a wrapped DEK and
  no master key is a file of random bytes.
* **Rotation is cheap.** Changing the master key rewraps the DEK per row
  instead of re-encrypting every payload — `Ring.Rewrap` does exactly that,
  and upgrades any remaining legacy wraps to PQ form on the way.
* **Quantum posture, stated plainly.** Envelope wraps: ML-KEM-1024 hybrid by
  default (above). Transit symmetric encryption: AES-256-GCM (128-bit PQ
  level). Transit *signatures* are Ed25519 — classical, not PQ-resistant —
  until ML-DSA is available from the Go standard library; verify-heavy or
  long-lived-signature users should treat Ed25519 transit keys as
  transitional. This is a cryptographic posture, not a formal certification.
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
# 2. with the server stopped, rewrap every row (live and history) under k2:
cofferd rekey --dry-run               # count what would move, write nothing
cofferd rekey                         # resumable: rows already on k2 are skipped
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
time, whether a username exists. There are two kinds: **session** tokens
(login, `COFFER_TOKEN_TTL`) and **named API tokens** — namespace-scoped,
minted only by a session, unable to administer anything, and expiring only
if given a TTL (see [Namespaces and API tokens](#namespaces-and-api-tokens)).

Other properties:

* **No plaintext in the audit log.** The path is always recorded; the value
  never. `keyring audit` is safe to pipe anywhere.
* **Generating and rotating are distinct audit verbs.** `secret.generate` for
  a value minted onto an empty path, `secret.rotate` for one that replaced an
  existing value — the same question, "when did this credential change", has a
  different answer depending on which. A revealed value is *also* audited as
  `secret.read`, so "was this ever shown to anybody" is answerable.
  (`keyring rotate` on a certificate is a `PUT` server-side, so it appears as
  `secret.write`: the server cannot tell a rotation from a `set`.)
* **Token and namespace changes are audited too** — `token.create`,
  `token.revoke`, `namespace.create/update/delete`,
  `namespace.member.add/remove` — and audit filters (`--action`, `--path`,
  `--since`, `--until`, `--denied`) are applied server-side, so a filtered
  view never silently misses entries outside the newest page.
* **Export is not a privilege.** It walks the paths your grants already cover.
  There is no endpoint that returns many secrets at once.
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
* **SQLite files are private.** The database, WAL and SHM files are chmod
  `0600`, the parent directory `0700`, and `secure_delete` zeroes freed pages.
* **An all-zero master key is refused at boot**, so a placeholder Secret
  cannot silently encrypt under a key with no entropy.
* **Request ids and structured logs.** Every response carries `X-Request-ID`;
  one JSON log line per request records method, route pattern, status,
  duration, peer address and (after auth) the user. Query strings and bodies
  are never logged, so `?value=` cannot put a secret in the log.
* **Prometheus metrics** at `GET /metrics`, admin-only unless
  `COFFER_METRICS_TOKEN` is set. Labels use route patterns, never concrete
  paths or usernames, so metrics cannot enumerate secrets or accounts.
* **Proxies are opt-in.** `X-Forwarded-For` is honored only from a peer in
  `COFFER_TRUSTED_PROXIES`; otherwise a caller could choose the address in the
  audit log and the login rate-limit bucket.
* **Login is rate limited** per client address (`COFFER_LOGIN_RATE`, default
  10/minute) before any Argon2 work, and `429` answers carry `Retry-After`.

### Tenant isolation: grants plus a private home

Every user shares one path tree, and access control is a per-user set of
**prefix grants**. On top of that, each non-admin gets an implicit
`read,write` grant on `/users/<username>` (or `/users/<user-id>` when the
username contains a character path segments do not allow). That home is
theirs alone: `bob` cannot read, write, delete or list `/users/alice`, even
by guessing the path. `keyring whoami` prints the home it was assigned.
An explicit admin grant on the exact same prefix replaces the implicit one,
so an operator can still narrow it; `COFFER_PERSONAL_NAMESPACE=false` turns
the feature off entirely.

Shared team data still works the documented way: `alice` with
`/team_a:read,write` sees `/team_a`, and a narrower grant
`/team_a/internal:read` carves out a read-only subtree. `authorize` runs on
every path-bearing handler, so a guessed path is still a denied one, and the
audit log records even denied attempts. Listings are intersected with the
caller's grants in SQL, never "fetch everything, filter in the UI". Only
`admin` accounts bypass grants, and user management and the audit log itself
are admin-only.

On top of grants, a **registered namespace** (see
[Namespaces and API tokens](#namespaces-and-api-tokens)) adds named
tenancy over the first path segment: membership is required to touch a
registered namespace at all, `reader` members cannot write, and a
namespace can be disabled whole. Grants still decide prefixes inside it.

If you need stronger isolation still (separate databases, separate
master keys per team, no shared path tree at all), run two `cofferd`
instances — one instance cannot model that by design.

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

**Connection pools scale per replica.** Every `cofferd` process opens its
own pool (`COFFER_DB_MAX_OPEN_CONNS`, default 10), so the total against
Postgres is `replicas × max_open` plus headroom for admin and migration
sessions. Stock Postgres allows 100 connections: the default 2 replicas ×
10 leaves ample room, and the boot log prints the per-replica ceiling
(`database pool … max_open_conns_per_replica`) so the arithmetic is visible
before the database starts refusing connections. To scale up, raise
`COFFER_DB_MAX_OPEN_CONNS`/`COFFER_DB_MAX_IDLE_CONNS` (an idle setting
above the open ceiling is clamped to it, as `database/sql` always did).
Measured on top of that: a single Postgres saturates (~1 core, ~4.4k
reads/s on the reference laptop) before pool size matters past ~25 —
see [docs/LOAD-TEST.md](docs/LOAD-TEST.md), and/or Postgres
`max_connections` together — connections are created on demand up to the
ceiling and recycled after `COFFER_DB_CONN_MAX_LIFETIME` (30m), with idle
ones closed after `COFFER_DB_CONN_MAX_IDLE_TIME` (5m). When
`replicas × max_open` approaches `max_connections`, put PgBouncer in
front in transaction-pooling mode instead of raising both — and smoke-test
that path first, since pooling modes interact with prepared statements.
SQLite stays single-connection by design (one writer, no pool to scale);
use Postgres wherever concurrent load matters.

**Schema changes apply themselves.** `cofferd` runs `Migrate` on every boot:
`CREATE TABLE IF NOT EXISTS` for a fresh database, plus the occasional
additive `ALTER TABLE` (for example the `type` column) for one that predates a
feature. There is no migration job and no migration table, so a rolling deploy
needs no PreSync hook — and an old row takes the column default, which is
what it was. Do not create the tables by hand; the process owns its schema.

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
make smoke     # boot a server, drive the CLI, assert on the results
make dist VERSION=v1.0.0   # the release tarballs + SHA256SUMS, reproducibly
make run-sqlite       # no Postgres at all
make dev-up           # local Postgres via docker compose
make render validate  # render the manifest and check it
make help             # every target
```

The race detector is not redundant with `go test ./...`. The server handles
concurrent requests against a shared store and a shared key ring, and a data
race there is a correctness bug that only ever appears under load — the
default run does not detect it.

### Releasing

```sh
make check && make smoke          # what CI runs
git tag v1.0.0 && git push origin v1.0.0
```

Pushing a `v*` tag triggers the `release` job, which builds the four platform
tarballs with `ci/release`, verifies each one (structure and architecture for
all four, a real execution for the runner's own platform), and publishes them
to a GitHub release with the checksums inline in the notes.

The artifacts are **reproducible**, which is what lets `Formula/coffer.rb`
carry a literal `sha256`: the archive's timestamp, ownership and member order
are fixed and the binaries are built with `-trimpath -buildvcs=false`, so
`make dist` here produces the bytes CI produced. When you cut a release,
update `version` and the four `sha256` values in `Formula/coffer.rb`.

### Layout

```
cmd/cofferd/          the server: flags, env, healthcheck, usage
cmd/keyring/          the CLI entry point
internal/cli/         command tree, config, HTTP client, rendering
internal/crypto/      envelope encryption — the only place plaintext exists
internal/paths/       path validation and prefix matching
internal/auth/        Argon2id, password policy, token hashing
internal/credtype/    credential type schemas: validation, encoding, inference
internal/rng/         the CSPRNG draws behind generated credentials
internal/store/       one SQL layer for Postgres and SQLite
internal/server/      HTTP handlers, authz, bootstrap, audit
ci/                   build-deploy, setup-gh-secrets, smoke, validate-manifest
ci/release/           the reproducible release packer
Formula/              the Homebrew formula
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
