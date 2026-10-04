#!/bin/bash -e
#
# Bootstrap the GitHub Actions variables and secrets this repo's deploy
# workflow reads. Run it from a shell that has already sourced the real
# values (../.envrc, copied from .envrc.example):
#
#   source .envrc && ./ci/setup-gh-secrets.sh
#
# It is destructive: every existing Actions variable and secret on the repo is
# deleted first, so the result is exactly the set below and nothing stale left
# behind. Requires `gh auth status` to be logged in with admin access.
#
# The one addition over a plain variable copy is the master key check below.
# GitHub will happily store a bad key, the workflow will happily render it
# into a manifest, and the first sign of the problem is a pod that starts and
# exits — with the reason in a log nobody is watching. Thirty seconds here
# beats an hour there.

REPO="${REPO:-rahulkj/coffer}"

# Refuse to push an empty value into a secret: `gh secret set --body ""`
# succeeds, and the failure then surfaces as an unexplained startup refusal
# from cofferd inside a Kubernetes pod.
require() {
    local missing=()
    for name in "$@"; do
        if [ -z "${!name:-}" ]; then
            missing+=("$name")
        fi
    done
    if [ ${#missing[@]} -gt 0 ]; then
        echo "✗ Not set in the environment: ${missing[*]}"
        echo "  This script does not read .envrc itself — source it first:"
        echo "    source .envrc && ./ci/setup-gh-secrets.sh"
        exit 1
    fi
}

# check_not_placeholder refuses the value a template ships with, so a
# half-filled .envrc cannot become the live configuration of a real repo.
check_not_placeholder() {
    case "${!1:-}" in
        *REPLACE_ME*|*replace-me*|*change-me*)
            echo "✗ $1 still looks like the template placeholder — refusing to set it on $REPO."
            exit 1
            ;;
    esac
}

# The master key must decode to exactly 32 bytes. A 32-CHARACTER base64
# string is 24 decoded bytes — close enough to pass a length check on the
# string, and far enough from 32 to be rejected only at startup, by a
# different error, in a different place. Validating here reports it as what
# it is, in one line, before anything is set.
check_master_key() {
    local decoded
    decoded="$(printf '%s' "$COFFER_MASTER_KEY" | base64 -d 2>/dev/null | wc -c | tr -d ' ')" || true
    if [ "${decoded:-0}" != "32" ]; then
        echo "✗ COFFER_MASTER_KEY decodes to ${decoded:-0} bytes, want exactly 32."
        echo "  Generate one with:  openssl rand -base64 32      (or: make keygen)"
        exit 1
    fi
}

require HARBOR_REGISTRY_URL HARBOR_PROJECT IMAGE_NAME SITE_NAME DOMAIN_NAME \
       DB_DRIVER COFFER_TOKEN_TTL
require DEPLOY_PAT HARBOR_USERNAME HARBOR_PASSWORD DATABASE_URL COFFER_MASTER_KEY

for name in HARBOR_REGISTRY_URL HARBOR_PROJECT IMAGE_NAME SITE_NAME DOMAIN_NAME \
            DB_DRIVER DEPLOY_PAT HARBOR_USERNAME HARBOR_PASSWORD \
            DATABASE_URL COFFER_MASTER_KEY; do
    check_not_placeholder "$name"
done

check_master_key

if [ "${#COFFER_TOKEN_TTL}" -lt 2 ]; then
    echo "✗ COFFER_TOKEN_TTL is empty — the workflow would render an empty TTL."
    exit 1
fi

echo "Setting Actions variables and secrets on $REPO..."
echo "  (every existing one is deleted first)"

# Delete all existing variables
echo "Deleting existing variables..."
gh variable list --repo "$REPO" --json name -q '.[].name' | while read -r name; do
  gh variable delete "$name" --repo "$REPO"
done

# Delete all existing secrets
echo "Deleting existing secrets..."
gh secret list --repo "$REPO" --json name -q '.[].name' | while read -r name; do
  gh secret delete "$name" --repo "$REPO"
done

# Set variables (non-secret, readable in the workflow file)
echo "Setting Actions variables..."
gh variable set HARBOR_REGISTRY_URL --body "$HARBOR_REGISTRY_URL" --repo "$REPO"
gh variable set HARBOR_PROJECT --body "$HARBOR_PROJECT" --repo "$REPO"
gh variable set IMAGE_NAME --body "$IMAGE_NAME" --repo "$REPO"
gh variable set SITE_NAME --body "$SITE_NAME" --repo "$REPO"
gh variable set REPLICAS --body "1" --repo "$REPO"
gh variable set DOMAIN_NAME --body "$DOMAIN_NAME" --repo "$REPO"
gh variable set DB_DRIVER --body "$DB_DRIVER" --repo "$REPO"
gh variable set COFFER_TOKEN_TTL --body "$COFFER_TOKEN_TTL" --repo "$REPO"
gh variable set VM_PLATFORM --body "vm" --repo "$REPO"
gh variable set PI_PLATFORM --body "pi" --repo "$REPO"

# Set secrets
echo "Setting Actions secrets..."
gh secret set DEPLOY_PAT --body "$DEPLOY_PAT" --repo "$REPO"
gh secret set HARBOR_USERNAME --body "$HARBOR_USERNAME" --repo "$REPO"
gh secret set HARBOR_PASSWORD --body "$HARBOR_PASSWORD" --repo "$REPO"
gh secret set DATABASE_URL --body "$DATABASE_URL" --repo "$REPO"
gh secret set COFFER_MASTER_KEY --body "$COFFER_MASTER_KEY" --repo "$REPO"

# Optional: retired keys, `id=base64,id=base64`. Absent, envsubst renders an
# empty string which cofferd reads as "no retired keys" — correct for a
# deployment that has never rotated. Only set when .envrc actually has it, so
# this script does not start demanding a key on an existing deployment.
#
# The same rule as the master key, applied to the whole list: every entry must
# decode to 32 bytes. One bad entry in a comma-separated list is rejected at
# startup with a message naming the id, which is a better failure than it
# used to be — but it is still a pod that will not start.
if [ -n "${COFFER_OLD_KEYS:-}" ]; then
    IFS=',' read -ra entries <<<"$COFFER_OLD_KEYS"
    for entry in "${entries[@]}"; do
        id="${entry%%=*}"
        b64="${entry#*=}"
        if [ -z "$id" ] || [ -z "$b64" ] || [ "$id" = "$b64" ]; then
            echo "✗ COFFER_OLD_KEYS entry '$entry' is not in id=base64 form."
            exit 1
        fi
        decoded="$(printf '%s' "$b64" | base64 -d 2>/dev/null | wc -c | tr -d ' ')" || true
        if [ "${decoded:-0}" != "32" ]; then
            echo "✗ COFFER_OLD_KEYS key '$id' decodes to ${decoded:-0} bytes, want 32."
            exit 1
        fi
    done
    echo "Setting COFFER_OLD_KEYS (${#entries[@]} retired keys)..."
    gh secret set COFFER_OLD_KEYS --body "$COFFER_OLD_KEYS" --repo "$REPO"
else
    echo "Skipping COFFER_OLD_KEYS (not set in .envrc) — no keys have been retired."
fi

# Optional: the bootstrap admin password. Absent, cofferd generates one and
# prints it once to the pod log. Present, it is used ONLY when the users
# table is completely empty — see k8s/deployment.yaml for why that guard is
# the thing that makes this variable safe to leave set.
if [ -n "${COFFER_ADMIN_PASSWORD:-}" ]; then
    if [ "${#COFFER_ADMIN_PASSWORD}" -lt 12 ]; then
        echo "✗ COFFER_ADMIN_PASSWORD is shorter than 12 characters — cofferd will refuse it."
        exit 1
    fi
    echo "Setting COFFER_ADMIN_PASSWORD..."
    gh secret set COFFER_ADMIN_PASSWORD --body "$COFFER_ADMIN_PASSWORD" --repo "$REPO"
    echo "  Remember to clear it in .envrc once you have signed in and changed it."
else
    echo "Skipping COFFER_ADMIN_PASSWORD (not set in .envrc) — cofferd will generate"
    echo "  one and print it to the pod log on first boot:"
    echo "    kubectl logs deploy/$SITE_NAME | grep -i password"
fi

echo ""
echo "Done! Repo variables and secrets on $REPO:"
gh variable list --repo "$REPO"
echo ""
gh secret list --repo "$REPO"
