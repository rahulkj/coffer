# Deploy and CI: how a push becomes a running server

```
push ──▶ build ──▶ image ──▶ deploy ──▶ deployment-manifests ──▶ ArgoCD ──▶ vm & pi
         fmt       multi-      render
         vet       arch        validate both
         test      push        commit both
         race      verify      push
         smoke     (BuildKit   (vm/ + pi/
                    export      coffer-deployment.yaml)
                    only!)
```

Harbor verification detail that nobody figures out the first time: **the
daemon cannot pull from this Harbor** — its pull is challenged by Cloudflare
and dies with an HTML "Just a moment…" page. Every step in the workflow that
would need to *pull* an image — `docker create`, a local `docker run`,
`docker save` — is gone on purpose. `docker buildx imagetools inspect` and `--push` work because BuildKit carries the same
authenticated session you hand it from `DOCKER_CONFIG`. To verify a pushed
image, export with `buildx --output type=local` and let BuildKit read the
files; the runner never pulls.

## Variable and secret surface

Actions variables (non-secret): `HARBOR_REGISTRY_URL`, `HARBOR_PROJECT`,
`IMAGE_NAME`, `SITE_NAME`, `DOMAIN_NAME`, `VM_PLATFORM`, `PI_PLATFORM`,
`DB_DRIVER`, `REPLICAS`, `COFFER_TOKEN_TTL`.

Secrets: `DEPLOY_PAT`, `HARBOR_USERNAME`, `HARBOR_PASSWORD`,
`DATABASE_URL`, `COFFER_MASTER_KEY`, `COFFER_OLD_KEYS` (optional),
`COFFER_ADMIN_PASSWORD` (optional).

`REPLICAS` controls `replicas: $REPLICAS` in `k8s/deployment.yaml`. The
workflow falls back to `'2'` if unset; `.envrc` writes `REPLICAS=1`
(user-local onboarding) and `setup-gh-secrets.sh` pins `REPLICAS=1` on the
repo, so both lands end up 1 unless you explicitly change one. Don't ship a
5-replica blast radius out of an unset variable.

## `.envrc` is tracked

This repo keeps `.envrc` in git — unlike the usual "ignore secrets" posture
— because the operator persona is small and private. The PAT and Harbor
robot password in it are then *present*, and hygiene becomes a rotation
drill: history keeps what was committed, so a leaked access means rotating
`DEPLOY_PAT` and the Harbor password, not fixing the file. `.env` and
`.env.*` stay ignored as the guardrail.

## Making a change to the manifest or CI

- Edit `k8s/deployment.yaml` (the template), not any rendered copy — the
  rendered file is a build output of the workflow.
- Render + validate locally before CI:

  ```sh
  source .envrc
  make render validate           # render to /tmp, then validate-manifest
  ```

- `ci/validate-manifest.go` is not `kubectl apply --dry-run=client`: it
  catches empty images, Service↔Deployment selector mismatches, `envFrom`
  names that do not match the ConfigMap/Secret in the file, unmatched
  container ports, missing `httpGet` paths on probes, missing envsubst
  placeholders like `$REPLICAS`, and absent probes for `runAsNonRoot`. It
  does all this before and after envsubst, both for `vm` and `pi`.

## First-boot details that surprise people

- Boot with a cold DB and no `COFFER_ADMIN_PASSWORD`: the server hashes a
  generated bootstrap password with Argon2id (64 MiB, slowest thing it does)
  and prints it once to stderr. It's in the pod logs; without
  `COFFER_ADMIN_PASSWORD` it exists nowhere again.
- The same boot creates the schema under a Postgres advisory lock, so a
  rolling-update of two replicas from the same image does not race itself.
- Probes are deliberately different endpoints: `/healthz` answers from the
  process *without* the database; `/readyz` pings the database. Do not swap
  them — it turns a database outage into a restart storm.
