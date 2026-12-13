---
name: Keyring
description: Working conventions for the keyring CLI — command tree, exit-code contract, env-over-config override order, grant syntax, bundle secrets, when stdin matters, and the error-message style this codebase (and README's homelab siblings) adheres to.
---

# Keyring

The operator face of Coffer. Its contract or scripts rots if you violate one
of the rules in this guide. Roughly: strict transport, explicit sources, no
hidden logging.

| Rule | Why it is the way it is |
| --- | --- |
| Output streams | secrets → stdout, metadata → stderr, errors → stderr as `error: …` |
| Exit codes | 0 ok / 1 refused / 2 usage — never a bare 403 |
| Secret sources in `set` | exactly one of stdin, `--value`, `--file`, `--field...`, `--generate`, `--username/--password`, `--password` |
| Writes are confirmed | overwrites and deletes need `--force`, otherwise refuse when not a TTY |
| Config paths | `$HOME/.coffer/config.json`, 0600 in a 0700 directory |
| Env wins over config | `COFFER_SERVER`/`COFFER_TOKEN`/`COFFER_USERNAME`/`COFFER_PASSWORD` always win |

## Paths

A segment is **letters, digits, `.` and `_`** — nothing else. `-`, `@`, `+`
and `:` are refused, client-side, as exit 2.

```sh
keyring set /tokens/api_token            # ok
keyring set /prod/tls/tls.crt            # ok — a dot is a file extension
keyring set /team-a/thing                # exit 2: "-" is not allowed
keyring set /user@example.com            # exit 2
keyring set /certs/tls:primary           # exit 2 — and ":" is the grant separator
```

The narrowing is not cosmetic: a grant is `<prefix>:<modes>`, so a colon in a
prefix gave `/a:b:read` two readings. Every character that is now gone meant
something different in a shell, a YAML key and a URL path component. All four
survivors are unreserved in RFC 3986, so `escapePath` is the identity on a
valid path.

## Short flag aliases

Every long flag has a short alias. The mapping is consistent across commands:

| Long | Short | Long | Short | Long | Short |
| --- | --- | --- | --- | --- | --- |
| `--json` | `-j` | `--no-color` | `-C` | `--server` | `-s` |
| `--user` | `-u` | `--password` | `-p` | `--wait` | `-w` |
| `--keep-server` | `-k` | `--raw` | `-r` | `--field` | `-f` |
| `--value` | `-v` | `--file` | `-i` | `--note` | `-n` |
| `--force` | `-y` | `--username` | `-u` | `--role` | `-r` |
| `--new-password` | `-p` | `--enable` | `-e` | `--disable` | `-d` |
| `--if-exists` | `-e` | `--prefix` | `-P` | `--recursive` | `-r` |
| `--actor` | `-a` | `--denied` | `-d` | `--limit` | `-l` |
| `--out` | `-o` | `--env` | `-e` | `--key-id` | `-k` |
| `--length` | `-L` | | | | |

Notes:
- `-f` is `--field` in `set`/`get`, but `--force` in `rm`/`users delete` — context-dependent.
- `-r` is `--raw` in `get`, `--recursive` in `ls`, `--role` in `users create/update`.
- `-p` is `--password` in `login`/`set`, `--new-password` in `users update`.
- `-e` is `--env` in `keygen`, `--enable` in `users update`, `--if-exists` in `rm`.
- `-d` is `--denied` in `audit`, `--disable` in `users update`.
- `-s` is `--server` in `login` only; the global `--server` has no short alias to avoid ambiguity.
- **`certgen`, `rotate`, `passgen`, `export` and `import` carry only the aliases a script types** — `-L`, `-y`, `-u`, `-n`, `-o`, `-i`, `-P`. Their flag-heavy flags (`--days`, `--cn`, `--alphabet`, `--format`, `--ca-path`, `--kind`) are long-form on purpose.

## Session

```sh
keyring login --server https://coffer.example.com --user alice
keyring login -s https://coffer.example.com -u alice -p 'secret'
keyring whoami        # role, grants as prefix table
keyring status        # healthz/readyz/session vs config and .envrc
keyring logout        # deletes the token from config; server revokes too
keyring logout -k     # keep-server: forget locally, don't revoke
keyring keygen        # -o bare secret format; --env emits export lines
keyring keygen -e     # same as --env
```

`login` times out rather than defaultise everything; `-wait` for 60s if a
server is mid-rolling. There is **no positional password** — use the env
or prompt. `COFFER_PASSWORD` is the scripted form.

## Namespaces, tokens, exec/restore

```sh
keyring namespace use prod          # local: relative paths → /prod/…
keyring --namespace stage get db/pass --raw   # global flag BEFORE the sub-command
keyring tokens create --name ci --namespace prod --mode read --ttl 720h
keyring tokens create --name ci --namespace prod   # default: read, NEVER expires
keyring tokens list --never; keyring tokens revoke ci
COFFER_TOKEN=<value> keyring get db/pass --raw   # the CI form; scope = prod+mode
keyring exec --env DB_PASS=/prod/db/pass -- ./deploy.sh   # child exit code propagates
keyring restore /prod/db/pass --version 3 --force
keyring completion bash
keyring transit create /transit/prod/key --type aes
printf 'payload' | keyring transit encrypt /transit/prod/key   # stdout: v1:<b64>
keyring transit sign /transit/prod/signing --message 'release-x' --type ed25519  # (key created with --type ed25519)
printf 'x' | keyring set db/password --ttl 720h   # leased static secret; reads 410 after expiry
keyring leases list; keyring leases renew <id> --ttl 24h; keyring leases revoke <id> --force
keyring database creds db/app --ttl 1h   # password → stdout, user/lease → stderr
```

Transit rules: paths in bodies server-side; encrypt/sign need write,
decrypt/verify read; verify exits 1 on invalid. Leases always finite
(`--ttl never` is tokens-only — `parseFiniteTTL` refuses it). Dynamic
creds need `COFFER_DYNAMIC_PG_ADMIN_URL` server-side or refuse 400.

Rules that bite: `--namespace` is global only before the sub-command
(after it, it is the command's own flag — `tokens create`). With no
current namespace, relative paths keep the legacy root-relative reading.
A token's value prints **once** at creation (stdout, or `--out` 0600);
sessions stay `COFFER_TOKEN_TTL`-bounded, API tokens default to never
expiring and can neither mint nor administer — `whoami` says so when the
presented credential is an API token. `exec` passes the child's exit code
through via `exitCodeError` instead of flattening it to 1.

## Generating and rotating

`passgen` works with **no server, no session and no network**. That is the
point: it is what you reach for when nothing else works.

```sh
keyring passgen                                  # offline, 24 chars to stdout
keyring passgen --length 64 --alphabet hex       # 12–1024, default 24
keyring passgen --alphabet alnum --symbols       # adds -_=+.@
keyring passgen --store /tokens/api              # THE SERVER MINTS IT
keyring passgen --store /tokens/api --show       # ...and print it once
keyring passgen --store /prod/db --username app  # stored as a bundle
keyring passgen --store /tokens/api --local      # generated here, sent as a PUT
keyring passgen -L 64                            # short alias
```

**`--store` mints server-side by default.** The value is never sent over the
wire and is **not returned** unless `--show`. Every copy of a credential is a
copy you must rotate when it leaks, so a token minted for a service should
never be readable by whoever minted it. `--local` is the escape hatch for
minting something you intend to read.

**A value with no username is a bare password, not a bundle.** An API token,
a webhook secret — anything that authenticates by possession alone:

```sh
keyring get /tokens/api --raw              # the value itself
keyring get /tokens/api --field password   # also works — same value
```

`set --password X` alone stores the same shape. `--username` alone is refused:
a username with no password is not a credential.

```sh
keyring rotate /tokens/api --show                  # new password, same path
keyring rotate /tokens/api --length 64 --force
keyring rotate /prod/db --local                    # keeps the username
keyring rotate /prod/tls/wildcard                  # re-issue the stored cert
keyring rotate /prod/tls/wildcard --days 90 --force
keyring rotate /prod/tls/leaf --ca-path /prod/tls/ca --force
```

`rotate` rules that are not negotiable:

- It **refuses a path that does not exist** (exit 1, names `passgen`).
- A `username`+`password` bundle **requires `--local`**. The server replaces a
  whole value and cannot be asked to keep the other fields, so rotating a
  bundle there would discard the username. It refuses instead.
- A certificate rotation reads the stored cert and re-issues from it — same
  CN, SANs, key algorithm, validity period — with a **new private key**.
- A cert bundle carrying a `ca` needs `--ca-path` or `--ca-cert`/`--ca-key`.
  It refuses rather than self-signing something that chains to nothing.
- `--dns` **replaces** the SAN list, so a hostname can be removed.
- `--kind password|cert` overrides the detection if you want to be explicit.

## Backup and restore

```sh
keyring export --out backup.json --force
keyring export /team_a --format yaml --out team_a.yaml --force
keyring export --force > all-secrets.json     # stdout, nothing else on it
keyring import --file backup.json --dry-run   # what would change
keyring import --file backup.json --force
cat backup.yaml | keyring import --force
```

`export` is the most dangerous command here and is deliberately awkward:

- **Never implicit.** No `ls --values`, no `get --all`.
- **Confirms, naming the count**, and refuses (exit 2) with no TTY unless
  `--force`.
- `--out` writes **0600**, re-applied over an existing file.
- Only what your **grants** already cover — a `/team_a` grant exports
  `/team_a`.
- To stdout it emits the document and **nothing else**; all commentary is on
  stderr.

The document is `{version, exported_at, server, count, secrets[]}` where each
entry is `{path, value, note}` — exactly what a `set` can write, and
deliberately not the version, key id or timestamps, which the server assigns.
Two exports of an unchanged store are byte-identical, so a backup is diffable.

`import` validates the **whole document before writing any of it**: a bad
path, a duplicate path, an unknown field or a newer `version` stops everything
rather than leaving a store eleven of twelve entries describe. The encoding is
detected from content, so a `.json` file holding YAML is read, not refused. An
import is N ordinary writes — each grant-checked, each audited — and there is
**no bulk endpoint** on the server.

Treat an export as a live credential. It is plaintext and holds every secret
you could read.

## Paths and grants

Paths are hand-validated; anything unprintable/whitespace/unclean is
refused client-side (exit 2), so no backslash or uppercase that a route
sees and a grant layer rejects.

```sh
keyring set /aws/prod/db --username ci --password "..."   # credentials bundle
keyring set /tls --field cert=cert.pem --field key=key.pem # optional PEM bundle
keyring set /svc/token < token.txt                          # opaque blob
keyring get /svc/token --raw > token.txt                    # no newline decoration
keyring get /svc/token --field value                        # same, via metadata id
keyring get /tls --field cert                               # one optional bundle field
keyring ls /services --recursive --long                     # list w/ metadata only
keyring rm /svc/token [--force] [--if-exists]               # still careful unless forced
keyring audit --limit 50 --actor alice --denied --json      # newest-first
```

Grants are attached to users: `keyring users grant alice --grant /team_a:read,write`.
Replace the whole set in one call rather than accumulating forever. The most
specific prefix decides reads/writes at the store; admins bypass.

A grant prefix is held to the same alphabet as a path — so **no colon** in a
prefix, which is what keeps `<prefix>:<modes>` unambiguous.

## Bundle secrets (the "one secret, optional subfields" shape)

A single secret's value may be a JSON object with any subset of named
pieces. `set --field name=path` and the convenience `--username/--password`
pair write that form. `get --field <name>` then reads the field back;
`--field value` still names the stored string, so scripting can round-trip
either flat strings or bundles with the same single command.

```sh
keyring set /services/tls/server --field cert=./fullchain.pem --field key=./privkey.pem
keyring get /services/tls/server --field cert
```

**A value with no username is not a bundle.** `set --password X` alone, and
anything `passgen` stores without `--username`, is a **bare string**. So
`--field password` answers on both shapes — it falls back to the whole value
when the value is not a JSON object — and a script does not have to know which
of the two it is reading.

## Certificate generation

```sh
# Wildcard cert with SANs, stored in Coffer
keyring certgen --cn *.example.com --dns *.example.com --dns example.com --days 365 --store /prod/tls/wildcard

# With IP SANs, written to files
keyring certgen --cn api.example.com --dns api.example.com --ip 10.0.0.1 --out-cert cert.pem --out-key key.pem

# Signed by a CA (CA cert+key read locally, never sent to server)
keyring certgen --cn *.example.com --ca-cert ca.pem --ca-key ca.key --store /prod/tls/leaf

# Signed by a CA that lives in Coffer — its key is read back and never leaves
keyring certgen --cn api.example.com --ca-path /prod/tls/ca --store /prod/tls/leaf
```

The private key is generated locally and never leaves the machine. Only the
resulting PEM bundle is sent to the server. `--key-type` selects `rsa`
(default) or `ecdsa`.

A self-signed cert is marked `IsCA` **and carries `KeyUsageCertSign`**, so
`certgen` can also produce the CA that leaves are signed by. It did not used
to: a CA without that bit signs nothing, and the chain fails at the leaf with
the leaf being innocent.

`--store` bundles `cert` and `key`, plus `ca` when one was used — so a
CA-signed leaf is self-contained for anyone verifying it.

## Exit codes and errors gotcha

A script wrapping `keyring` is expected to rely on three states:
`0` — worked; `1` — server refused (existence, denial, disabled account);
`2` — the invocation itself decided the answer before touching the network
( wrong path syntax, mutually exclusive flags, `--force` needed on a
non-TTY overwrite ). A 403 like "no grant covers X for user Y (grants: A B C)"
must NOT be flattened to a bare "403"; the message style names the deciding
grant, and any new code that hides it breaks the audit-before-answer shape
this project keeps.

## The config file: why it's never a version problem

It holds one token, at `$HOME/.coffer/config.json` — a dotfile, not the
platform config directory, so the path is one string on every OS. `~/.config`
on Linux and `~/Library/Application Support` on macOS meant the same command
described a different file on every machine, which is the wrong property for
the file a person has to go and find when a login has not worked.

It was at the old path before v1.0.0, and the old path is still **read** as a
fallback so an upgrade does not silently log anybody out. Writes go only to
the new one. `COFFER_JSON=1`, `NO_COLOR=1`, `COFFER_CONFIG=/etc/...` handle
override; `--config` is not a flag on purpose — env wins.
