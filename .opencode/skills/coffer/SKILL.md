---
name: Coffer
description: Orientation and working conventions for the Coffer secrets store repo — envelope-encryption server (cofferd) + CLI (keyring), one SQL layer over Postgres and SQLite, authz by most-specific path grant, scratch image, dual-cluster (vm and pi) manifests.
---

# Coffer

Read this before changing anything. It is the rules this codebase enforces
on itself, the ones that were broken before, and where the lies are —
"same codebook" like `project-tracker`.

**Reference files** (read the one you need, not all):

| File | What is in it |
| --- | --- |
| `references/data-plane.md` | Envelope encryption, AAD, rotate/rewrap, one-store-two-dialects rules, authz prefix model, the segment alphabet, server-side minting, why there is no bulk endpoint |
| `references/deploy-and-ci.md` | Dockerfile scratch-image cross-compile, REPLICAS, vm+pi renders, image verify (no daemon pull!), envvars, manifests repo, GitHub secrets, the release pipeline |

## What Coffer is

A secrets store: `cofferd` (Go; Postgres or SQLite; one binary serving HTTP)
plus `keyring` (Go CLI). Secrets are addressed by hierarchical paths
(`/services/tls/server`), encrypted at rest with envelope crypto, read and
written via `/api/v1/secrets/...`, permissioned by per-user prefix grants,
and every access (even a blocked attempt) lands in the audit log minus the
value.

```
cmd/cofferd/     main, env config, healthcheck subcommand
cmd/keyring/     CLI entrypoint
internal/cli/    command tree, config, HTTP client, rendering   (see keyring skill)
internal/crypto/ envelope encryption — only place plaintext exists
internal/paths/  path validation, prefix matching, namespace names
internal/ttl/    human durations for token lifetimes (d/w/y, never)
internal/auth/   Argon2id, password policy (no composition rules), tokens as sha256
internal/rng/    the CSPRNG draws behind generated credentials
internal/store/  one SQL layer for Postgres AND SQLite
internal/server/ routes, handlers, bootstrap, authz
ci/              smoke, validate-manifest, build-deploy, setup-gh-secrets
ci/release/      the reproducible release packer
Formula/         the Homebrew formula
k8s/             the manifest template
```

`internal/rng` exists so both binaries can mint a password without importing
each other's machinery: `cofferd` links `internal/auth` anyway for Argon2id,
`keyring` must not pull the system's one KDF into a client binary to draw
bytes from `crypto/rand`. One `Password`, so there is one definition of what a
generated password looks like.

## Running + checking it

```bash
make check          # fmt + vet + test — what CI runs
make smoke          # end-to-end against built binaries; requires `make bin` first
make run-sqlite     # no Postgres at all
make check race     # race detector is separate and worth it
go test -race ./...
```

`make smoke` is the gate people write against `ci/smoke.sh`. It's Linux-grep
and BSD-stat fragile (we fixed both): on a fresh CI runner, always assume the
point of the run is that it compiles and all assertions pass; an
assertion-failing smoke test is your code bug, not infrastructure — check the
`kept for inspection` line of the output.

## The rules that bite

- **Envelope AAD binds the path.** Both GCM invocations take the secret's
  path as AAD. Changing the DEK/master-key wiring without updating the caller
  drops the AAD and makes every old ciphertext unopenable.
- **Most-specific prefix decides.** `authorize` refuses if grants are not
  longest-first; the store sorts by `LENGTH(prefix) DESC`. A user with
  `/alice:read` cannot see `/bob/...`; admin bypasses grants.
- **Bootstrap once only.** `countUsers == 0` gate at boot, else any stale
  `COFFER_ADMIN_PASSWORD` would silently reset access. Don't re-arm it.
- **pathGuard lives outside ServeMux.** ServeMux 307-redirects unclean
  paths (`//`, `/a/./b`, trailing `/`) and that would leak an ACL path to a
  redirect. Anything that wraps the mux must stay out there.
- **A path segment is letters, digits, `.` and `_`.** `-`, `@`, `+`, `:` were
  removed so a grant's `<prefix>:<modes>` is unambiguous. Keep
  `paths.AllowedByte` as the answer for every new caller.
- **Never add a bulk endpoint.** `export`/`import` are N ordinary
  grant-checked, audited writes on purpose.
- **`POST /api/v1/secrets/generate` takes its path in the body** so no path
  becomes unreachable behind a more specific route.
- **One SQL layer over two dialects.** Queries are written once with `?`,
  rewritten by `rebind` with quote/dollar-quoting awareness. Do NOT use
  `$N` inline or `INSERT OR IGNORE`, `RETURNING` with different syntax.
- **Configured as base64 of 32 bytes.** A 32-*character* base64 is 24
  decoded bytes and gets rejected at `crypto.NewRing`; setup-gh-secrets
  checks; never shrink a base64 string to "shorter" keys.
- **`-X main.version`, not the full path.** Main-package symbols need
  `-X main.version=...`; `-X
  github.com/rahulkj/coffer/cmd/cofferd.version` silently leaves a binary
  reporting `dev`. `internal/cli.version` *does* use the full path — it's
  not a main package.
- **Docker builds need `GOOS=${TARGETOS} GOARCH=${TARGETARCH}`.** Shipping
  the toolchain's own arch twice was broken once; the workflow now
  extracts both legs and `file`s them.
- **`.envrc` with real secrets is tracked now.** That was a deliberate
  decision for low-risk personal ops. Rotating after history: anything
  new that ever goes wrong means you treat the tracked creds as known.

## Verify after any change

`make check`, `make smoke`, and one manifest render+validate:

```bash
SITE_NAME=coffer IMAGE=... PLATFORM=vm DOMAIN_NAME=... DB_DRIVER=pg \
  DATABASE_URL=... COFFER_MASTER_KEY=... envsubst < k8s/deployment.yaml > /tmp/rendered.yaml
go run ./ci validate-manifest /tmp/rendered.yaml
```

Details that actually need the references: the crypto/rotate story →
`references/data-plane.md`; `Dockerfile`/Dockerfile-only concerns + the
image verify steps + REPLICAS/vm/pi + CI render → `references/deploy-and-ci.md`.
