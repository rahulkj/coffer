# coffer — production image (multi-stage, Go 1.27, final stage `scratch`)
#
# Two binaries ship: cofferd (the server) and keyring (the CLI), so an
# operator can `docker run --entrypoint /keyring <image> ls /` against a pod
# without a second image to build, publish or keep at the same version.
#
# ---------------------------------------------------------------------------
# Why the final stage is `scratch`
# ---------------------------------------------------------------------------
# This stores other people's secrets. The attack surface worth worrying about
# in a running container is everything that is present but unused: a shell,
# a package manager, a dynamic loader, an interpreter with a standard library.
# None of them are needed to serve an HTTP API, so none of them are here.
#
# The cost is real and is accepted knowingly: there is no shell to exec into,
# so debugging a running pod means `kubectl debug` with an ephemeral
# container rather than `kubectl exec`. That is a worse interactive
# experience and a better default, and the manifest's probes are chosen to
# make it rarely necessary (see k8s/deployment.yaml).
#
# A distroless base was the other option. It would add a shell-free but
# patched Debian userland — but it pulls from a registry this cluster does
# not otherwise use, and an image that cannot be pulled is worse than one
# that is merely larger. `scratch` needs nothing from any registry but the
# build stage, which is Docker Hub, already reachable.
#
# ---------------------------------------------------------------------------
# Cross-compilation
# ---------------------------------------------------------------------------
# The build stage pins $BUILDPLATFORM, so compilation happens natively on the
# runner for BOTH targets and QEMU emulation never runs Go. That is possible
# because everything is static: CGO_ENABLED=0 with modernc.org/sqlite (pure
# Go, no cgo) and pgx (pure Go). If a cgo dependency were ever added this
# stops holding — the build stage would have to become $TARGETPLATFORM and
# the arm64 leg would compile under emulation, which is the setup that made
# the sibling project-tracker's image build take 30 minutes.
#
# What crosses the architecture boundary is therefore only two static
# binaries and an empty directory — and "static" is the load-bearing word.
# Go cross-compiles with GOOS/GOARCH set explicitly, so the runner's CPU
# never matters; the build stage's --platform=$BUILDPLATFORM is only there
# to keep the toolchain itself native. If GOARCH were left unset, the
# toolchain would build for its own architecture and BOTH legs of the
# manifest list would ship the same binaries — while `docker buildx
# imagetools inspect` and `grep linux/arm64` both kept passing, because the
# manifest *list* is per-leg even when the bytes are not.
ARG BUILDPLATFORM
ARG TARGETPLATFORM
# The two that actually drive `go build` cross-compilation. Declaring them
# explicitly is the whole fix: without ARG TARGETARCH in scope, the build
# silently defaults to the toolchain's own architecture and both manifest
# legs ship the same binaries.
ARG TARGETOS
ARG TARGETARCH

# ---------------------------------------------------------------------------
# Stage 1 — build
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
# Re-declared inside the stage: an ARG set before the first FROM is in scope
# only for FROM lines, not for the RUN steps below. Without this re-declaration
# ${TARGETARCH} would expand to an empty string and the build would silently
# produce the toolchain's own architecture — which is exactly the bug the
# header comment describes.
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src

# Dependencies first, so a source-only change does not re-run the download.
# go.sum is copied alongside go.mod: without it `go mod download` would need
# network access to verify, and a missing go.sum fails the build at the far
# end of a long compile instead of immediately.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

# VERSION is the commit sha, supplied by the workflow. It reaches both
# binaries: cofferd prints it on -version and puts it in its startup log line,
# and keyring prints it on --version. A version that says "dev" in production
# is how a bug report ends up not knowing what it was running.
ARG VERSION=dev
# -trimpath removes absolute build paths from the binary. They are not secret
# in themselves, but they leak the builder's filesystem layout into crash
# output and `go version -m`, and they make the binary differ between machines
# — which defeats the reproducibility the rest of this build is aiming at.
# -s -w strip the symbol table and DWARF: nothing here is going to be
# debugged with dlv against the shipped artifact, and together they cut the
# binary roughly in half.
RUN --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    for pkg in cofferd keyring; do \
      CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
        -trimpath \
        -ldflags "-s -w \
          -X github.com/rahulkj/coffer/cmd/cofferd.version=${VERSION} \
          -X github.com/rahulkj/coffer/internal/cli.version=${VERSION}" \
        -o "/out/${pkg}" "./cmd/${pkg}"; \
    done

# The writable directory for the sqlite fallback. Created here rather than in
# the runtime stage because `scratch` has no shell to run `mkdir` in — this is
# the only way to get a directory, an empty one, into a final image with no
# RUN instruction.
#
# It exists so that `docker run` with no configuration at all works, writing
# to /var/lib/coffer/coffer.db. Production sets COFFER_DB_DRIVER=postgres and
# never touches it, but an image that fails to boot when someone forgets that
# variable costs an hour every time.
RUN mkdir -p /out/var/lib/coffer /out/etc/ssl/certs

# ca-certificates is copied rather than installed in the final stage (which
# cannot install anything). cofferd needs it for exactly one case: a Postgres
# connection with sslmode=require, which is what the managed database in this
# cluster uses. Without it every TLS database connection fails with
# "x509: certificate signed by unknown authority" — an error that reads like a
# server misconfiguration and is really a missing file.
RUN apk add --no-cache ca-certificates && \
    cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/

# ---------------------------------------------------------------------------
# Stage 2 — runtime
# ---------------------------------------------------------------------------
FROM scratch AS runtime

# Static binaries, the CA bundle, and the data directory. Nothing else.
COPY --from=build /out/cofferd /cofferd
COPY --from=build /out/keyring /keyring
COPY --from=build /out/etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# --chown so the non-root user below can write here. Omitting it leaves the
# directory owned by root, and the first sqlite boot fails with
# "unable to open database file" — an error from deep inside the driver that
# names neither the path nor the permission.
COPY --from=build --chown=65532:65532 /out/var/lib/coffer /var/lib/coffer

# Numeric, because `scratch` has no /etc/passwd for a name to resolve from.
# 65532 is the conventional "nobody"/distroless nonroot id; nothing in this
# image looks a user up, so the absence of the file is not a problem.
USER 65532:65532

ENV COFFER_SQLITE_PATH=/var/lib/coffer/coffer.db
# The production default is Postgres; the variable above only applies when
# COFFER_DB_DRIVER is left unset. It is set here rather than in the manifest
# so that a hand-run container behaves the same as a scheduled one.

EXPOSE 8080

# Liveness, via the binary's own subcommand — see runHealthCheck for why this
# is not curl (there is no shell in this image) and why it probes /healthz
# rather than /readyz (a database blip must stop traffic, not restart pods).
#
# start-period covers the first boot, where the schema is created and the
# bootstrap admin may be hashed: Argon2id at 64 MiB on a cold cache is the
# slowest thing this process ever does, and a probe firing during it would
# count as a failure.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/cofferd", "healthcheck"]

# ENTRYPOINT rather than CMD, so `docker run <image> healthcheck` and
# `docker run <image> --version` work without spelling out the binary.
ENTRYPOINT ["/cofferd"]
