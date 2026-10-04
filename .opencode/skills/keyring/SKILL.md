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
| Secret sources in `set` | exactly one of stdin, `--value`, `--file`, `--field...`, `--username/--password` |
| Writes are confirmed | overwrites and deletes need `--force`, otherwise refuse when not a TTY |
| Config paths | `~/.config/coffer/config.json`, 0600 |
| Env wins over config | `COFFER_SERVER`/`COFFER_TOKEN`/`COFFER_USERNAME`/`COFFER_PASSWORD` always win |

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

Notes:
- `-f` is `--field` in `set`/`get`, but `--force` in `rm`/`users delete` — context-dependent.
- `-r` is `--raw` in `get`, `--recursive` in `ls`, `--role` in `users create/update`.
- `-p` is `--password` in `login`/`set`, `--new-password` in `users update`.
- `-e` is `--env` in `keygen`, `--enable` in `users update`, `--if-exists` in `rm`.
- `-d` is `--denied` in `audit`, `--disable` in `users update`.
- `-s` is `--server` in `login` only; the global `--server` has no short alias to avoid ambiguity.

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

Grants are attached to users: `keyring users grant alice --grant /team-a:read,write`.
Replace the whole set in one call rather than accumulating forever. The most
specific prefix decides reads/writes at the store; admins bypass.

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

## Certificate generation

```sh
# Wildcard cert with SANs, stored in Coffer
keyring certgen --cn *.example.com --dns *.example.com --dns example.com --days 365 --store /prod/tls/wildcard

# With IP SANs, written to files
keyring certgen --cn api.example.com --dns api.example.com --ip 10.0.0.1 --out-cert cert.pem --out-key key.pem

# Signed by a CA (CA cert+key read locally, never sent to server)
keyring certgen --cn *.example.com --ca-cert ca.pem --ca-key ca.key --store /prod/tls/leaf
```

The private key is generated locally and never leaves the machine. Only the
resulting PEM bundle is sent to the server. `--key-type` selects `rsa`
(default) or `ecdsa`.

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

It holds one token. `COFFER_JSON=1`, `NO_COLOR=1`, `COFFER_CONFIG=/etc/...`
handle override; `--config` is not a flag on purpose — env wins.
