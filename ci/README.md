# coffer — CI and GitOps delivery

How a push to this repository becomes a running secrets server, what each
stage checks, and what to do when one of them fails.

The short version:

```
push ──▶ build ──▶ image ──▶ deploy ──▶ rahulkj/deployment-manifests ──▶ ArgoCD ──▶ cluster
         fmt       multi-    render      vm/ and pi/                    syncs both
         vet       arch      validate
         test      push      commit
         race      verify
         smoke
```

Three jobs, each one separated from the next because its failure is a
*different kind* of failure and should be visible as one:

| Job       | Fails when…                                                        |
|-----------|--------------------------------------------------------------------|
| `build`   | the code is wrong — formatting, vet, tests, the end-to-end path     |
| `image`   | the artifact is wrong — a build, a push, a missing architecture     |
| `deploy`` | the deployment is wrong — a manifest, a missing secret, a selector  |

`concurrency` serializes pushes per branch, so two commits never race to
push the manifests repo (the second would fail on a non-fast-forward).
It also means a slow job blocks the queue behind it — which is why `image`
has its own 60-minute budget instead of sharing `build`'s.

---

## 1. One-time setup

### Provision the database

Coffer needs a Postgres database and there is no superuser credential in
this repository, so this step is manual — deliberately. A secrets store
whose database can be created by a CI token is a secrets store whose
database can be read by a CI token.

```sql
CREATE USER coffer WITH PASSWORD 'change-me';
CREATE DATABASE coffer OWNER coffer;
CREATE DATABASE coffer_test OWNER coffer;   -- optional, for CI
```

Then put the connection string in `.envrc`:

```sh
export DATABASE_URL='postgres://coffer:change-me@db-host:5432/coffer?sslmode=require'
```

`sslmode=require` unless the database is inside the cluster with its own
CA. An unencrypted connection to a managed database sends the master key
derivation inputs and every token over the network in the clear.

### Create the keys

```sh
make keygen            # prints: export COFFER_MASTER_KEY='...' + COFFER_ACTIVE_KEY_ID
```

or `openssl rand -base64 32`. Either way, **exactly 32 bytes decoded** —
a 32-character base64 string is 24 bytes and `ci/setup-gh-secrets.sh`
rejects it before it can become a Deployment that starts and exits.

Back this up somewhere that is not this repository. Losing it makes every
stored secret permanently unreadable; there is no recovery path, because
a recovery path would be a second place the key is kept.

### Configure and push the repository

```sh
cp .envrc.example .envrc    # fill in the real values
source .envrc
./ci/setup-gh-secrets.sh    # DESTRUCTIVE: deletes and re-sets every variable/secret
```

`.envrc` is tracked in this private repo (the five Hugo-site siblings do the
same). `.envrc.example` is also tracked. The `.env` guardrail still rejects
any local `.env`/`.env.*` file, so accidental `.env` variants stay out.

Note on rotation: if the DEPLOY_PAT or Harbor credentials in the tracked
`.envrc` are ever exposed beyond this private repo, rotate them — history
keeps what it had; a one-line `unset COFFER_ADMIN_PASSWORD` before a commit
changes the present tense, not the past.

The script validates before it sets anything: no template placeholders, a
32-byte master key, every retired key in the list also 32 bytes, and a
bootstrap password that clears the same 12-character floor the server
enforces.

---

## 2. What CI needs from the repository

### Variables (non-secret, `gh variable set`)

| Name                 | Example                    | Used by                        |
|----------------------|----------------------------|--------------------------------|
| `HARBOR_REGISTRY_URL`| `harbor.cloudlab.rocks`    | `image`, `deploy`              |
| `HARBOR_PROJECT`     | `public`                   | `image`, `deploy`              |
| `IMAGE_NAME`         | `coffer`                   | `image`, `deploy`              |
| `SITE_NAME`          | `coffer`                   | `deploy` — resource-name prefix|
| `DOMAIN_NAME`        | `k8s.lab.int`              | `deploy` — ingress host        |
| `VM_PLATFORM`        | `vm`                       | `deploy` — host prefix         |
| `PI_PLATFORM`        | `pi`                       | `deploy` — host prefix for pi  |
| `DB_DRIVER`          | `pg`                       | `deploy`                       |
| `COFFER_TOKEN_TTL`   | `12h`                      | `deploy` (login **session** tokens only) |

Token policy beyond the session TTL is **not** workflow-substituted — the
server defaults apply unless set in the manifest's ConfigMap:
`COFFER_ALLOW_NEVER_TOKENS` (default `true`; `false` refuses
never-expiring API tokens), `COFFER_TOKEN_MAX_TTL` (no cap by default),
and `COFFER_NAMESPACES` (default `true`; `false` disables namespace
membership enforcement). See the commented entries in
`k8s/deployment.yaml`.

### Secrets (`gh secret set`)

| Name                   | Why it is a secret                                             |
|------------------------|----------------------------------------------------------------|
| `DEPLOY_PAT`           | pushes to `rahulkj/deployment-manifests`                       |
| `HARBOR_USERNAME`      | registry write                                                 |
| `HARBOR_PASSWORD`      | registry write                                                 |
| `DATABASE_URL`         | contains the database password                                 |
| `COFFER_MASTER_KEY`    | **the** key — everything stored is unreadable without it       |
| `COFFER_OLD_KEYS`      | optional; retired keys are still keys                          |
| `COFFER_ADMIN_PASSWORD`| optional; used only when the users table is empty              |

`IMAGE_NAME` and `SITE_NAME` are both `coffer` because the image is
`harbor/…/coffer` and the Kubernetes resources are
`coffer`, `coffer-config`, `coffer-secret`, `coffer-svc`. They are
separate variables because nothing forces them to match — and in the
sibling project they are the two that get out of step first.

---

## 3. Migrations run in the pods, not in a hook

**There is no migration Job, and that is deliberate.**

A Kubernetes sync hook has ordering rules that make a hook reading the
same ConfigMap and Secret that the sync *itself creates* wait for them
while they wait for it. It reports `OutOfSync` on every resource with the
latest revision already fetched — which reads like a fetch problem and
never is. The sibling project shipped that trap; see
`ci/README.md` in `project-tracker` for the full account of it.

Coffer needs no migration step anyway:

* The schema is created by the process that owns it, on **every boot**,
  from idempotent `IF NOT EXISTS` statements.
* Those statements take a **Postgres advisory lock**, so both replicas of
  a rolling update running them simultaneously is safe rather than a race.
* A broken schema change shows up as a Deployment that does not become
  `Ready` — visible in `kubectl get pods` within seconds — instead of a
  sync that blocks for ten minutes and retries forever with nothing
  logged.

The cost is that the first boot is slower (schema plus a bootstrap admin
hashed with Argon2id at 64 MiB). The probes allow for it: `start-period`
on the image's `HEALTHCHECK`, `initialDelaySeconds` on the readiness
probe.

---

## 4. What the manifest produces

`k8s/deployment.yaml`, rendered by `envsubst`, yields six resources:

| Kind                 | Name                  | Purpose                                        |
|----------------------|-----------------------|------------------------------------------------|
| `ConfigMap`          | `coffer-config`       | listen address, driver, log level, TTL         |
| `Secret`             | `coffer-secret`       | `DATABASE_URL`, `COFFER_MASTER_KEY`, …         |
| `Deployment`         | `coffer`              | 2 replicas, rolling, `maxUnavailable: 0`       |
| `Service`            | `coffer-svc`          | ClusterIP, port 80 → container 8080            |
| `PodDisruptionBudget`| `coffer`              | `minAvailable: 1` — a drain never empties it   |
| `IngressRoute`       | `coffer`              | `Host(coffer.vm.k8s.lab.int)` on Traefik       |

An nginx `Ingress` block sits commented at the end of the template for
clusters that run ingress-nginx instead.

### Probes

The two probes are different endpoints on purpose:

* **Liveness → `/healthz`.** Answers from the process *without touching
  the database*. A Postgres blip must drain traffic, not restart pods —
  restarting cannot fix an unreachable database, and it takes down a
  process that would have recovered on its own the moment the database
  returned.
* **Readiness → `/readyz`.** Pings the database and answers `503` while
  it is unreachable, so the pod drops out of the Service endpoints
  instead of serving `500`s.

Conflating them is the single most common way a database outage becomes
an outage of *everything*.

### Security and scaling

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532          # matches the image's USER
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: [ALL] }
  seccompProfile: { type: RuntimeDefault }
```

`readOnlyRootFilesystem` holds because with `COFFER_DB_DRIVER=postgres`
nothing is written at runtime: the schema already exists, logs go to
stdout, Argon2 allocates memory rather than files. **Set it to `false`
and give the container a volume at `/var/lib/coffer` if you ever move
this deployment onto sqlite** — the image ships that directory writable
for exactly that case, and the read-only root would override it.

`requests` are set for the real peak (Argon2id is 64 MiB *per hash*, and
a burst of logins allocates one per request), with `limits` above that
again: hitting a memory limit means `OOMKill`, and a killed secrets
server is worse than an over-scheduled node.

An `HorizontalPodAutoscaler` block sits commented at the end. Before
raising `maxReplicas`, check the connection limit on the pooled Postgres
endpoint — this server opens a connection per query.

---

## 5. Local use

```sh
make check                     # fmt + vet + test — what CI runs
make race                      # the same tests under the race detector
make smoke                     # boot a server, drive the CLI, 40 assertions
make build                     # ./bin/cofferd and ./bin/keyring
make run-sqlite                # no Postgres at all
make dev-up                    # local Postgres via docker compose
make render validate           # render the manifest and check it
```

### Manually, exactly as CI does

```sh
source .envrc
export IMAGE="$HARBOR_REGISTRY_URL/$HARBOR_PROJECT/$IMAGE_NAME:local"
./ci/build-deploy.sh build_and_push
./ci/build-deploy.sh deploy vm
```

### The manifest validator

```sh
go run ./ci validate-manifest /tmp/coffer-deployment.yaml
```

`kubectl apply --dry-run=client` is **not** a substitute. It validates
each document against the API schema, which is a much weaker property:
an empty image string, a Service selecting a label no pod has, and an
unsubstituted `$DATABASE_URL` are all perfectly valid Kubernetes.

What it checks instead:

* every required kind is present (and at least one of
  `IngressRoute`/`Ingress`)
* no `$VARIABLE` survived `envsubst`, and no variable is referenced that
  the workflow does not export
* the Service selector matches the Deployment's pod template labels
* the Service's `targetPort` matches a `containerPort`
* the `envFrom` references name the ConfigMap and Secret in the same file
* `DATABASE_URL` and `COFFER_MASTER_KEY` are non-empty
* the image is tagged — not empty, not `:latest`
* `runAsNonRoot` is declared
* liveness and readiness probes exist and name a path

Rendering the raw template through it reports every unsubstituted
variable once, sorted by line — a one-off `envsubst` with an empty
environment is the single most common cause of a bad deploy.

---

## 6. ArgoCD

CI does not `kubectl apply` to production. It commits the rendered file
to `rahulkj/deployment-manifests`:

```
vm/coffer-deployment.yaml
pi/coffer-deployment.yaml
```

ArgoCD watches that path and syncs the change. The repository it writes
to is where the **rendered** manifest lives — meaning the database URL and
the master key are in plain text there. Treat that repository as a secret
store: private, tight access, and no forks.

The local path (`./ci/build-deploy.sh deploy`) applies directly, which is
what you want on a development cluster where a two-minute round trip beats
a push-then-wait.

### First boot

```sh
kubectl logs deploy/coffer | grep -i password
```

If `COFFER_ADMIN_PASSWORD` is unset, cofferd generates one and prints it
**once**. Change it immediately, then clear the variable:

```sh
keyring login --server https://coffer.vm.k8s.lab.int --user admin
keyring users update admin --new-password '<a real passphrase>'
# then: unset COFFER_ADMIN_PASSWORD in .envrc && ./ci/setup-gh-secrets.sh
```

Leaving it set is safe — the create only happens when the users table is
*completely* empty — but a password that stays in an environment file is
one that will eventually be read by something that should not have it.

---

## 7. Gotchas

**The build refuses with `COFFER_MASTER_KEY decodes to N bytes`.**
Correct. The key must be base64 of exactly 32 bytes.
`openssl rand -base64 32` or `make keygen`. A 32-*character* base64
string is 24 decoded bytes, which passes a string-length check and fails
at startup with a much less helpful message.

**`image: ""` in the rendered manifest.**
`envsubst` replaces an unset variable with an empty string — it does not
error. The workflow gates on every required variable before rendering for
exactly this reason, and the validator catches it again afterwards.

**The image reports `exec format error` on one architecture.**
The push succeeded but produced only one architecture. Both jobs grep the
manifest for `linux/amd64` and `linux/arm64` after pushing; if you see
this, the verification step was skipped or bypassed. Re-run with
`make image-inspect IMAGE=…`.

**The healthcheck subcommand exits 1 inside the image.**
The image is `scratch`: no shell, no curl. `HEALTHCHECK` runs
`/cofferd healthcheck`, which is the binary probing itself. A failure
means the server is not answering `/healthz` — check the pod log, not the
Dockerfile.

**`keyring` says "not signed in" in CI.**
Set `COFFER_TOKEN` to a token you already hold, or use
`COFFER_USERNAME`/`COFFER_PASSWORD` with `keyring login`. The CLI never
prompts when stdin is not a terminal — a script that hangs waiting for a
password is worse than one that fails.

**A deploy is `OutOfSync` with the latest revision already fetched.**
Not a fetch problem. Look at the *newest* pod's events first: a schema
change that does not apply makes the Deployment never reach `Ready`,
which ArgoCD reports as a sync failure because the health check never
passes. There is no hook to inspect — that is the design above.

**`set` from a script fails with "pass --force to confirm it".**
The path already exists, and there is no terminal to ask. `--force` (or
`--if-exists` for `rm`) is the explicit answer. The CLI refuses to guess
because guessing is how a deploy script silently overwrites the
credential it was supposed to replace.

**The rendered manifest is in the manifests repository.**
By design — that is what ArgoCD reads. It contains the database URL and
the master key in plain text. If that repository is ever made public, or
an `IMAGE`/`DATABASE_URL` value is ever committed to *this* one, rotate
the key: `keyring`'s path namespace is re-encrypted under a new key and
the old one is moved to `COFFER_OLD_KEYS`, then removed after every row
has been rewrapped.
