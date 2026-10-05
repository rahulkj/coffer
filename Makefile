# coffer — common developer / operator tasks.
# Run `make` (or `make help`) to list targets.

# NOTE on the comments below: each one is on its OWN line on purpose. An inline
# `#` comment keeps the alignment whitespace before it as part of the value, so
# `SITE_NAME ?= coffer   # a note` sets SITE_NAME to "coffer   " — with trailing
# spaces. Harmless inside a docker tag (the shell collapses them), but it
# produced "out /tmp/coffer     -deployment.yaml" the moment SITE_NAME was used
# to build a filename.

# Resource-name prefix substituted into k8s/deployment.yaml.
SITE_NAME  ?= coffer
# Every resource in that manifest targets the `default` namespace.
NAMESPACE  ?= default
# The label the Service, the Deployment and the PDB all select on.
APP_LABEL  ?= app=$(SITE_NAME)

# The values below are substituted into k8s/deployment.yaml by `make render`,
# mirroring what .github/workflows/deploy.yml does from the repository's
# variables and secrets. Anything left empty renders as an empty string, which
# cofferd reads as "not configured" — but an empty IMAGE would produce an
# invalid manifest and an empty COFFER_MASTER_KEY a server that refuses to
# start, so `render` refuses instead of deploying either.
PLATFORM       ?= vm
DOMAIN_NAME    ?= k8s.lab.int
DB_DRIVER      ?= pg
OUT            ?= /tmp/$(SITE_NAME)-deployment.yaml

# Version stamped into both binaries. Defaults to the current commit so a
# local build reports something traceable rather than "dev" — an unlabelled
# binary in a bug report is worse than no version at all.
VERSION        ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)

# Where the two binaries land. ./bin mirrors the directory the Dockerfile
# and the skills both expect, and putting them in the tree (rather than
# /tmp) means `./bin/keyring` works after any target without a path hunt.
BIN            ?= ./bin

# Where `make install` puts the binaries. Defaults to $(go env GOPATH)/bin.
# Override PREFIX to install somewhere else — PREFIX=/usr/local make install.
PREFIX         ?= $(shell go env GOPATH)/bin
DESTDIR        ?=

# Match flags used by both `make build` and the Dockerfile's stage 1, so a
# binary that passes locally is the one that passes in CI — including the
# ldflags, which is where a version mismatch would otherwise creep in.
LDFLAGS = -s -w \
  -X main.version=$(VERSION) \
  -X github.com/rahulkj/coffer/internal/cli.version=$(VERSION)

.PHONY: help build bin install dist test race vet fmt lint check clean \
        run run-sqlite keygen build-image push-image image-inspect \
        render validate k8s-apply k8s-secret k8s-delete logs restart \
        dev-up dev-down smoke

help:
	@echo "Targets:"
	@echo "  make build                        Build cofferd and keyring into ./bin"
	@echo "  make install                      Install keyring CLI to $(PREFIX)/bin"
	@echo "  make test                         Run every package's tests"
	@echo "  make race                         Run the tests under the race detector"
	@echo "  make check                        fmt + vet + test — what CI runs"
	@echo "  make run                          Run the server (needs COFFER_MASTER_KEY)"
	@echo "  make run-sqlite                   Run against a local ./coffer.db, no Postgres"
	@echo "  make keygen                       Generate a master key and print the export lines"
	@echo "  make build-image [IMAGE=r:t]      Build the production Docker image"
	@echo "  make push-image  [IMAGE=r:t]      Push the image"
	@echo "  make image-inspect [IMAGE=r:t]    Verify both arches are present and in sync"
	@echo "  make render      [OUT=file]       envsubst k8s/deployment.yaml (dry-run gate)"
	@echo "  make validate                     Validate the rendered manifest"
	@echo "  make k8s-apply                    Render + validate + apply the manifest"
	@echo "  make k8s-secret  DATABASE_URL=... COFFER_MASTER_KEY=...  Create/update the k8s Secret"
	@echo "  make logs                         Tail pod logs"
	@echo "  make restart                      Roll the Deployment"
	@echo "  make dev-up                       Start local Postgres (docker compose)"
	@echo "  make dev-down                     Stop local Postgres"
	@echo "  make smoke                        End-to-end check against a running server"
	@echo ""
	@echo "Override any of: SITE_NAME NAMESPACE IMAGE PLATFORM DOMAIN_NAME DB_DRIVER OUT VERSION"

# --- Build -------------------------------------------------------------------
build: bin

bin:
	@mkdir -p $(BIN)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/cofferd ./cmd/cofferd
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/keyring ./cmd/keyring
	@echo "built $(BIN)/cofferd and $(BIN)/keyring ($(VERSION))"

# install puts the keyring CLI into $(PREFIX)/bin (default /usr/local/bin).
# Override PREFIX for a user-local install: PREFIX=$(HOME)/.local make install
install: bin
	@mkdir -p $(DESTDIR)$(PREFIX)/bin
	@install -m 0755 $(BIN)/keyring $(DESTDIR)$(PREFIX)/keyring
	@echo "installed $(DESTDIR)$(PREFIX)/keyring ($(VERSION))"

# dist is `build` plus the cross-compiled tarballs the release would ship.
# Not a separate idea — the same two commands for two GOOS/GOARCH pairs, so
# that a local artifact and a released one are byte-comparable.
dist:
	@mkdir -p dist
	@for target in "linux amd64" "linux arm64" "darwin arm64"; do \
	  set -- $$target; \
	  out=dist/coffer-$$1-$$2; \
	  mkdir -p $$out; \
	  CGO_ENABLED=0 GOOS=$$1 GOARCH=$$2 go build -trimpath -ldflags "$(LDFLAGS)" -o $$out/cofferd ./cmd/cofferd; \
	  CGO_ENABLED=0 GOOS=$$1 GOARCH=$$2 go build -trimpath -ldflags "$(LDFLAGS)" -o $$out/keyring ./cmd/keyring; \
	  tar -czf $$out.tar.gz -C dist coffer-$$1-$$2; \
	  rm -rf $$out; \
	  echo "dist/coffer-$$1-$$2.tar.gz"; \
	done

# --- Quality -----------------------------------------------------------------
test:
	go test ./...

# Race, not just test: the server handles concurrent requests against a
# shared store and a shared key ring, and a data race there is a
# correctness bug that only ever appears under load. The default test run
# does not detect it.
race:
	go test -race ./...

vet:
	go vet ./...

# fmt is a CHECK, not a rewrite: `gofmt -l` prints the files that would
# change and exits 0 either way, so this has to compare against empty —
# otherwise a formatting regression passes silently because the linter was
# happy to report it and move on.
fmt:
	@out=$$(gofmt -l .); \
	if [ -n "$$out" ]; then \
	  echo "✗ these files are not gofmt-clean:"; \
	  echo "$$out"; \
	  gofmt -d $$out; \
	  exit 1; \
	fi; \
	echo "✓ gofmt clean"

lint: fmt vet

# check is what CI runs, in the order that fails fastest: formatting first
# (instant, and the most common), then vet (a few seconds, catches a class
# of real bugs), then the tests (the slow part, so nothing cheap has
# already failed by the time it starts).
check: fmt vet test
	@echo "✓ all checks passed"

clean:
	rm -rf $(BIN) dist
	go clean -testcache

# --- Run ---------------------------------------------------------------------
# The master key is required before anything starts, so `run` checks for it
# rather than letting cofferd fail two seconds later with the same message
# — a Makefile target that tells you which variable to export is a faster
# answer than a stack trace from a Go process.
run: bin
	@test -n "$$COFFER_MASTER_KEY" || { \
	  echo 'ERROR: COFFER_MASTER_KEY is not set.'; \
	  echo "  make keygen                     # generate one and print export lines"; \
	  echo "  export COFFER_MASTER_KEY=\"\$$(keyring keygen)\""; \
	  exit 1; }
	$(BIN)/cofferd

# SQLite, for running the server with no Postgres at all. The whole point
# is that the DB_DRIVER branch is exercised locally the same way it is in
# production — a store layer only ever tested against one dialect is a
# store layer with a bug waiting in the other.
run-sqlite: bin
	@test -n "$$COFFER_MASTER_KEY" || { \
	  echo 'ERROR: COFFER_MASTER_KEY is not set — run `make keygen` first.'; \
	  exit 1; }
	COFFER_DB_DRIVER=sqlite COFFER_SQLITE_PATH=$${COFFER_SQLITE_PATH:-./coffer.db} $(BIN)/cofferd

keygen: bin
	@$(BIN)/keyring keygen --env

# --- Docker ------------------------------------------------------------------
build-image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE) .

push-image:
	docker push $(IMAGE)

# image-inspect is the gate CI uses after a multi-arch push: a buildx push
# that silently produced one architecture reports success, and the failure
# then surfaces as `exec format error` on the platform that was missing —
# at runtime, in a pod, with a message that names neither the image nor
# the reason.
image-inspect:
	@test -n "$(IMAGE)" || { echo 'ERROR: IMAGE is empty — set IMAGE=registry/repo:tag'; exit 1; }
	docker buildx imagetools inspect $(IMAGE)
	@digest=$$(docker buildx imagetools inspect --raw $(IMAGE) | grep -o 'sha256:[a-f0-9]*' | head -1); \
	for p in linux/amd64 linux/arm64; do \
	  found=$$(docker buildx imagetools inspect --format '{{json .Manifest}}' $(IMAGE) 2>/dev/null | grep -c "$$p" || true); \
	  if [ "$$found" -eq 0 ]; then \
	    echo "✗ $$p missing from $(IMAGE)"; \
	    exit 1; \
	  fi; \
	done; \
	echo "✓ both architectures present in $(IMAGE) ($$digest)"

# --- Kubernetes --------------------------------------------------------------
# Reads DATABASE_URL and COFFER_MASTER_KEY from the environment:
#
#   source .envrc && make k8s-apply
#
# Refusing to render with an empty IMAGE or COFFER_MASTER_KEY is deliberate:
# envsubst substitutes an unset variable with an empty string, which is a
# syntactically valid manifest and an invalid deployment. The validator
# catches both, but catching it here means the failure happens in a shell
# that says which variable to export instead of in CI.
render:
	@test -n "$(IMAGE)" || { \
	  echo 'ERROR: IMAGE is empty — set IMAGE=registry/repo:tag'; exit 1; }
	@test -n "$$COFFER_MASTER_KEY" || { \
	  echo 'ERROR: COFFER_MASTER_KEY is not set.'; \
	  echo "  openssl rand -base64 32   # or: make keygen"; \
	  exit 1; }
	@test -n "$$DATABASE_URL" || { \
	  echo 'ERROR: DATABASE_URL is not set.'; \
	  echo "  source .envrc    # see .envrc.example for the format"; \
	  exit 1; }
	@command -v envsubst >/dev/null || { \
	  echo 'ERROR: envsubst not found — brew install gettext'; exit 1; }
	SITE_NAME=$(SITE_NAME) NAMESPACE=$(NAMESPACE) IMAGE=$(IMAGE) \
	PLATFORM=$(PLATFORM) DOMAIN_NAME=$(DOMAIN_NAME) DB_DRIVER=$(DB_DRIVER) \
	COFFER_TOKEN_TTL=$${COFFER_TOKEN_TTL:-12h} \
	REPLICAS=$${REPLICAS:-2} \
	DATABASE_URL=$$DATABASE_URL \
	COFFER_MASTER_KEY=$$COFFER_MASTER_KEY \
	COFFER_OLD_KEYS=$${COFFER_OLD_KEYS:-} \
	COFFER_ADMIN_PASSWORD=$${COFFER_ADMIN_PASSWORD:-} \
	envsubst < k8s/deployment.yaml > $(OUT)
	@echo "rendered k8s/deployment.yaml -> $(OUT)"
	@echo "  NOTE: $(OUT) contains the database URL and master key in plain text."

validate: render
	go run ./ci validate-manifest $(OUT)

k8s-apply: validate
	kubectl -n $(NAMESPACE) apply -f $(OUT)

k8s-secret:
	@test -n "$(DATABASE_URL)" || { \
	  echo 'ERROR: DATABASE_URL is not set.'; \
	  echo "  export DATABASE_URL='postgresql://<user>:<change-me>@<db-host>:5432/<db-name>?sslmode=require'"; \
	  exit 1; }
	@test -n "$(COFFER_MASTER_KEY)" || { \
	  echo 'ERROR: COFFER_MASTER_KEY is not set.'; \
	  echo "  export COFFER_MASTER_KEY=\"\$$(openssl rand -base64 32)\"   # keep it: losing it loses every secret"; \
	  exit 1; }
	kubectl -n $(NAMESPACE) create secret generic $(SITE_NAME)-secret \
	  --from-literal=DATABASE_URL='$(DATABASE_URL)' \
	  --from-literal=COFFER_MASTER_KEY='$(COFFER_MASTER_KEY)' \
	  --from-literal=COFFER_OLD_KEYS="$${COFFER_OLD_KEYS:-}" \
	  --from-literal=COFFER_ADMIN_PASSWORD="$${COFFER_ADMIN_PASSWORD:-}" \
	  --dry-run=client -o yaml | kubectl apply -f -

k8s-delete:
	kubectl -n $(NAMESPACE) delete -f $(OUT) --ignore-not-found

logs:
	kubectl -n $(NAMESPACE) logs -l $(APP_LABEL) -f --tail=100

restart:
	kubectl -n $(NAMESPACE) rollout restart deployment/$(SITE_NAME)
	kubectl -n $(NAMESPACE) rollout status deployment/$(SITE_NAME) --timeout=120s

# --- Local development -------------------------------------------------------
dev-up:
	docker compose up -d postgres
	@echo "waiting for postgres..."
	@until docker compose exec -T postgres pg_isready -U coffer >/dev/null 2>&1; do \
	  sleep 1; \
	done
	@echo "✓ postgres ready on localhost:5432 (db=coffer, user=coffer)"

dev-down:
	docker compose down

# --- Smoke test --------------------------------------------------------------
# The end-to-end check the README promises: boot a server on a scratch
# database, drive the CLI through the whole lifecycle, and assert on the
# results. It runs against a real process rather than a test fixture
# because the failures worth catching — a wrong default port, a key that
# will not decode, a token stored with the wrong mode — only appear when
# the binaries are actually wired together.
smoke: bin
	./ci/smoke.sh
