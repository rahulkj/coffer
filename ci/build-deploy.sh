#!/bin/bash -e
#
# Build + push the multi-arch image, or apply/remove the deployment on a
# cluster from the same k8s/deployment.yaml template CI renders.
#
#   ./ci/build-deploy.sh build_and_push          # build, push, verify
#   ./ci/build-deploy.sh deploy vm               # render, validate, roll out
#   ./ci/build-deploy.sh undeploy vm             # tear down
#   ./ci/build-deploy.sh smoke                   # end-to-end check locally
#
# Credentials and per-environment values come from ../.envrc (copy
# .envrc.example). The repo tracks the filled-in .envrc without
# reservation, because this is a private repo — double check the location
# before sending a clone anywhere public, and rotate, do not swap and
# forget.
#
# This is the manual path. The supported path is CI: push to main, and
# ArgoCD syncs whatever lands in rahulkj/deployment-manifests.

set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ENVRC="$REPO_DIR/.envrc"
if [ ! -f "$ENVRC" ]; then
    echo "✗ $ENVRC not found — copy .envrc.example to .envrc and fill it in."
    exit 1
fi
# shellcheck source=/dev/null
source "$ENVRC"

# VERSION only matters for the local tag. CI tags the commit sha; there is no
# git repo requirement here, so default to something readable.
export VERSION="${VERSION:-local}"
# IMAGE is one template variable left to .envrc by the sibling project, which
# quietly renders an empty `image:` and a confusing apply failure. Derive it so
# `build_and_push` immediately followed by `deploy` just works.
export IMAGE="${IMAGE:-$HARBOR_REGISTRY_URL/$HARBOR_PROJECT/$IMAGE_NAME:$VERSION}"
export PLATFORM="${PLATFORM:-vm}"

# Where `render` writes. A scratch path by default, on purpose: the rendered
# copy has DATABASE_URL and COFFER_MASTER_KEY substituted in plain text, and
# the one thing that turns a normal deployment into a real incident is a
# rendered manifest committed next to its template. /tmp is outside the
# repository, so it cannot be.
export OUT="${OUT:-/tmp/${SITE_NAME:-coffer}-deployment.yaml}"

# Same list the workflow gates on. envsubst replaces an UNSET variable with an
# empty string, so a typo in .envrc renders a valid manifest with `image: ""`
# and a pod that never starts. Refusing here means the failure is a message
# naming the variable rather than an event in `kubectl describe pod`.
require_render_values() {
    local missing=()
    for name in SITE_NAME IMAGE PLATFORM DOMAIN_NAME DB_DRIVER DATABASE_URL \
                COFFER_MASTER_KEY; do
        if [ -z "${!name:-}" ]; then
            missing+=("$name")
        fi
    done
    if [ ${#missing[@]} -gt 0 ]; then
        echo "✗ Not set: ${missing[*]}"
        echo "  These are read from .envrc — check the ones that came back empty."
        exit 1
    fi
}

build_and_push() {
    # Skip `docker login` — its daemon preflight ping to /v2/ gets a 403 from
    # Harbor/Cloudflare before credentials are used. BuildKit's push only needs
    # an auth config (same challenge/token flow podman uses).
    export DOCKER_CONFIG="${DOCKER_CONFIG:-$REPO_DIR/.docker-harbor}"
    mkdir -p "$DOCKER_CONFIG"
    # `tr -d '\n'` matters: GNU base64 wraps at 76 columns and BSD base64 does
    # not, so an unwrapped string is the only portable form.
    cat > "$DOCKER_CONFIG/config.json" <<EOF
{
  "auths": {
    "$HARBOR_REGISTRY_URL": {
      "auth": "$(printf '%s' "$HARBOR_USERNAME:$HARBOR_PASSWORD" | base64 | tr -d '\n')"
    }
  }
}
EOF

    # Multi-arch build via Docker buildx (podman's multi-pipeline build silently
    # drops one architecture from the manifest list). Requires a buildx
    # container builder with binfmt registered for cross-arch emulation.
    docker buildx create --use --name coffer-builder 2>/dev/null || docker buildx use coffer-builder
    docker run --privileged --rm tonistiigi/binfmt --install all

    docker buildx build \
        --platform linux/amd64,linux/arm64 \
        --provenance=false \
        --build-arg "VERSION=$VERSION" \
        --tag "$HARBOR_REGISTRY_URL/$HARBOR_PROJECT/$IMAGE_NAME:$VERSION" \
        --tag "$HARBOR_REGISTRY_URL/$HARBOR_PROJECT/$IMAGE_NAME:latest" \
        --push "$REPO_DIR"

    docker buildx imagetools inspect "$IMAGE" | tee /tmp/manifest.txt
    grep -q 'linux/amd64' /tmp/manifest.txt
    grep -q 'linux/arm64' /tmp/manifest.txt
    echo "✅ Multi-arch manifest contains both amd64 and arm64 ($IMAGE)"

    # The manifest list can be per-leg while the bytes are not (see the
    # Dockerfile's cross-compilation note), so check the binaries too.
    # `file` does not execute them, which is why this works for arm64 on an
    # amd64 machine.
    for leg in amd64:x86-64 arm64:aarch64; do
        platform="linux/${leg%%:*}"
        want="${leg##*:}"
        out="/tmp/coffer-image-export-${leg%%:*}"
        rm -rf "$out"
        # Same Harbor quirk as the workflow: the docker daemon cannot pull
        # from this registry (Cloudflare challenge on its request), so the
        # old `docker create`/`docker cp` probe in this step would fail
        # before ever inspecting a byte. BuildKit goes through the same
        # authenticated path the push used — letting it export the final
        # stage's filesystem directly instead of pulling image bytes.
        docker buildx build \
            --platform "$platform" \
            --provenance=false \
            --build-arg "VERSION=$VERSION" \
            --output "type=local,dest=$out" \
            "$REPO_DIR"
        if file "$out/cofferd" | grep -q "$want"; then
            echo "✅ $platform binary is $want"
        else
            echo "✗ $platform image contains a binary that is not $want:"
            file "$out/cofferd"
            exit 1
        fi
    done
}

render() {
    require_render_values
    command -v envsubst >/dev/null || {
        echo "✗ envsubst not found — brew install gettext"
        exit 1
    }
    SITE_NAME="$SITE_NAME" IMAGE="$IMAGE" PLATFORM="$PLATFORM" \
    DOMAIN_NAME="$DOMAIN_NAME" DB_DRIVER="$DB_DRIVER" \
    COFFER_TOKEN_TTL="${COFFER_TOKEN_TTL:-12h}" \
    REPLICAS="${REPLICAS:-2}" \
    DATABASE_URL="$DATABASE_URL" COFFER_MASTER_KEY="$COFFER_MASTER_KEY" \
    COFFER_OLD_KEYS="${COFFER_OLD_KEYS:-}" \
    COFFER_ADMIN_PASSWORD="${COFFER_ADMIN_PASSWORD:-}" \
    envsubst < "$REPO_DIR/k8s/deployment.yaml" > "$OUT"
    echo "✅ rendered -> $OUT"
    echo "   NOTE: $OUT contains the database URL and master key in plain text."
}

# The gate before anything is applied. `kubectl apply --dry-run=client` is not
# a substitute: it validates each document against the API schema, and an empty
# image, a Service selecting a label no pod has, and an unsubstituted
# $DATABASE_URL are all perfectly valid Kubernetes.
validate() {
    (cd "$REPO_DIR" && go run ./ci validate-manifest "$OUT")
}

deploy() {
    render
    validate

    kubectl config use-context "kubernetes-admin-$PLATFORM@kubernetes-$PLATFORM"

    echo "▶ Deploying '$SITE_NAME' to $PLATFORM..."

    # No migration Job to wait for, and that is deliberate. cofferd creates
    # its own schema on boot from idempotent, advisory-locked statements —
    # a PreSync hook would wait for resources this very sync creates, which
    # is how the sibling project's deploys ended up OutOfSync forever with
    # the latest revision already fetched.
    kubectl -n "${NAMESPACE:-default}" apply -f "$OUT"

    echo "⏳ Waiting for rollout..."
    kubectl -n "${NAMESPACE:-default}" rollout status "deployment/$SITE_NAME" \
        --timeout="300s"

    echo "⏳ Waiting for readiness..."
    kubectl -n "${NAMESPACE:-default}" wait --for=condition=ready \
        "pod -l app=$SITE_NAME" --timeout="120s" 2>/dev/null || true

    echo "✅ Deployment '$SITE_NAME' is deployed and ready."
    echo ""
    echo "First boot only — if COFFER_ADMIN_PASSWORD was unset, the generated"
    echo "password is in the log and printed exactly once:"
    echo "  kubectl -n ${NAMESPACE:-default} logs deploy/$SITE_NAME | grep -i password"
}

undeploy() {
    kubectl config use-context "kubernetes-admin-$PLATFORM@kubernetes-$PLATFORM"

    echo "▶ Checking if deployment '$SITE_NAME' exists..."
    if kubectl -n "${NAMESPACE:-default}" get deployment "$SITE_NAME" >/dev/null 2>&1; then
        echo "✔ Deployment exists. Deleting..."
        kubectl -n "${NAMESPACE:-default}" delete -f "$OUT" --ignore-not-found
    else
        echo "➖ Deployment does not exist..."
        # Still delete by name: a half-applied deploy leaves a ConfigMap or
        # an Ingress with no Deployment, and the manifest is not the only
        # thing that was created.
        kubectl -n "${NAMESPACE:-default}" delete \
            deployment,svc,pdb,configmap,secret,ingressroute \
            -l "app=$SITE_NAME" --ignore-not-found
    fi
    echo "✅ '$SITE_NAME' has been undeployed."
}

usage() {
    echo "Usage: ./ci/build-deploy.sh [build_and_push|deploy <pi|vm>|undeploy <pi|vm>|smoke|render|validate]"
}

if [ -z "${1:-}" ]; then
    usage
    exit 1
fi

case $1 in
    build_and_push)
        build_and_push
        ;;
    render)
        render
        ;;
    validate)
        render
        validate
        ;;
    smoke)
        exec "$REPO_DIR/ci/smoke.sh"
        ;;
    deploy)
        case "${2:-}" in
            pi|vm) export PLATFORM="$2" ;;
            *) echo "Usage: ./ci/build-deploy.sh deploy <pi|vm>"; exit 1 ;;
        esac
        deploy
        ;;
    undeploy)
        case "${2:-}" in
            pi|vm) export PLATFORM="$2" ;;
            *) echo "Usage: ./ci/build-deploy.sh undeploy <pi|vm>"; exit 1 ;;
        esac
        if [ ! -f "$OUT" ]; then
            # Nothing to delete FROM, but the resources exist by name and
            # label. Render a throwaway so `kubectl delete -f` has
            # something complete to work from — deleting by manifest is
            # what removes the ConfigMap, Secret and IngressRoute that
            # `kubectl delete deployment` would leave behind.
            render
        fi
        undeploy
        ;;
    *)
        usage
        exit 1
        ;;
esac
