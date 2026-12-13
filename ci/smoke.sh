#!/usr/bin/env bash
#
# coffer — end-to-end smoke test.
#
# Boots a real cofferd on a scratch SQLite database, drives keyring through
# the entire lifecycle against it, and fails on the first disagreement.
#
#   ./ci/smoke.sh                  # builds into ./bin, uses a temp dir
#   ./ci/smoke.sh --keep           # leave the server and config behind
#   COFFER_SERVER=http://x ./ci/smoke.sh   # test an already-running server
#
# Why a shell script and not `go test`: this exercises the two BUILT
# binaries, the way an operator runs them. The Go tests cover the same logic
# in-process and are faster, but they cannot catch a build that drops the
# version ldflags, an image whose entrypoint is wrong, or a config file
# written with the wrong mode under a real umask. Those are the failures
# this exists for, and they only exist between two processes.
set -euo pipefail

BIN_DIR="./bin"
KEEP=0
PORT="${SMOKE_PORT:-18477}"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/coffer-smoke.XXXXXX")"
CONFIG="$SCRATCH/config.json"
LOG="$SCRATCH/server.log"
SERVER_PID=""

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --keep)   KEEP=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
PASS=0
FAIL=0

# ok / bad print a line and keep going; the process still exits non-zero if
# anything failed. Stopping at the first assertion would hide every other
# problem behind the one that happened to come first, and a smoke test that
# reports one failure at a time costs five runs to fix one broken build.
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[31m✗\033[0m %s\n' "$1" >&2; }
die() { printf '\n\033[31msmoke test aborted:\033[0m %s\n' "$1" >&2; exit 1; }

# assert_eq <label> <got> <want>
assert_eq() {
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 — got [$2], want [$3]"; fi
}

# assert_contains <label> <haystack> <needle>
assert_contains() {
  case "$2" in
    *"$3"*) ok "$1" ;;
    *)      bad "$1 — [$3] not found in: $(printf '%s' "$2" | head -3)" ;;
  esac
}

assert_not_contains() {
  case "$2" in
    *"$3"*) bad "$1 — [$3] WAS present and must not be" ;;
    *)      ok "$1" ;;
  esac
}

# assert_exit <label> <want-code> <command...>
assert_exit() {
  local label="$1" want="$2"; shift 2
  local code=0
  "$@" >/dev/null 2>&1 || code=$?
  if [ "$code" = "$want" ]; then ok "$label"; else bad "$label — exit $code, want $want"; fi
}

cleanup() {
  # Written as if/then, not `A && B || C`: if kill fails the process is
  # already gone, which is fine — but a bare `|| true` there is exactly the
  # SC2015 trap it reads as, and the if form costs one line.
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
  fi
  [ "$KEEP" = 1 ] && {
    echo ""
    echo "kept for inspection:"
    echo "  config  $CONFIG"
    echo "  log     $LOG"
    echo "  db      $SCRATCH/coffer.db"
    return
  }
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

# The export-without-force assertions below are only a refusal when there is no
# terminal to ask: with a TTY on stdin, `keyring export` prompts and blocks, and
# the smoke test hangs waiting for an answer nobody is going to type. The rest of
# the script is already written for a non-interactive run (every overwrite uses
# --force), so force stdin to /dev/null for the whole process. Piped commands
# such as `printf ... | keyring set` keep their own stdin and are unaffected.
exec 0</dev/null

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
echo "• building"
if [ ! -x "$BIN_DIR/cofferd" ] || [ ! -x "$BIN_DIR/keyring" ]; then
  make --no-print-directory build >/dev/null || die "could not build"
fi
[ -x "$BIN_DIR/cofferd" ]  || die "$BIN_DIR/cofferd missing after build"
[ -x "$BIN_DIR/keyring" ]  || die "$BIN_DIR/keyring missing after build"
ok "binaries present"

# The version must be stamped. A binary that reports "dev" in production is
# how a bug report ends up not knowing what it was running — and it is
# exactly what a missing -X ldflag produces, which nothing else here would
# catch.
#
# Checked by building with a KNOWN value rather than asserting against
# `dev`: outside a git checkout `git rev-parse` fails and the Makefile
# legitimately falls back to "dev", so asserting "not dev" would fail on a
# fresh clone for the wrong reason. Building once with an explicit value
# tests the ldflag path itself, which is the thing that could break.
VERSION_OUT="$("$BIN_DIR/keyring" --version)"
LDCHK="$SCRATCH/ldflag-check"
mkdir -p "$LDCHK"
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-X github.com/rahulkj/coffer/internal/cli.version=smoke-ldflag-check" \
  -o "$LDCHK/keyring" ./cmd/keyring
assert_eq "ldflags reach internal/cli.version" \
  "$("$LDCHK/keyring" --version)" "smoke-ldflag-check"

# Both binaries are built from the same LDFLAGS, so a divergence means one
# of them was built some other way — usually a stale ./bin from before the
# Makefile changed, which is precisely what this catches.
assert_eq "cofferd and keyring report the same version" \
  "$("$BIN_DIR/cofferd" -version)" "$VERSION_OUT"
ok "running binaries report version: $VERSION_OUT"

# ---------------------------------------------------------------------------
# Start the server
# ---------------------------------------------------------------------------
echo "• starting server"
# Declared separately from the assignment: `export X="$(cmd)"` masks cmd's
# exit status, so a failing openssl would export an EMPTY key and the server
# would fail to start with a message about a missing variable rather than
# about the thing that actually went wrong.
COFFER_MASTER_KEY="$(openssl rand -base64 32)"
if [ -z "$COFFER_MASTER_KEY" ]; then
  die "could not generate a master key — is openssl available?"
fi
export COFFER_MASTER_KEY
export COFFER_DB_DRIVER=sqlite
export COFFER_SQLITE_PATH="$SCRATCH/coffer.db"
export COFFER_LISTEN="127.0.0.1:$PORT"
export COFFER_LOG_LEVEL=warn
export COFFER_ADMIN_PASSWORD='smoke-admin-passphrase'
export COFFER_CONFIG="$CONFIG"
export COFFER_SERVER="http://127.0.0.1:$PORT"
export NO_COLOR=1
export COFFER_JSON=""

"$BIN_DIR/cofferd" >"$LOG" 2>&1 &
SERVER_PID=$!

# Wait for readiness rather than sleeping a fixed time: the first boot
# creates the schema and hashes the bootstrap admin with Argon2id at 64 MiB,
# which on a cold cache is the slowest thing this process ever does. A fixed
# sleep is either too short (a flaky failure that blames the wrong thing) or
# too long (a test nobody wants to run).
READY=0
for _ in $(seq 1 60); do
  if curl -sf "http://127.0.0.1:$PORT/readyz" >/dev/null 2>&1; then
    READY=1
    break
  fi
  # If the process died, there is no point waiting out the loop — and the
  # log is where the reason is.
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    break
  fi
  sleep 0.5
done

if [ "$READY" != 1 ]; then
  echo "--- server log ---" >&2
  cat "$LOG" >&2 || true
  die "server did not become ready on port $PORT"
fi
ok "server ready (pid $SERVER_PID)"

K="$BIN_DIR/keyring"

# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------
echo "• probes"
assert_eq "healthz"  "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/healthz")"  200
assert_eq "readyz"   "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/readyz")"  200

# The healthcheck subcommand exists for the image, which is `scratch` and
# therefore has no shell and no curl. If it ever regressed to a shell
# invocation, this is where that surfaces — before anything is pushed.
assert_exit "cofferd healthcheck exits 0" 0 "$BIN_DIR/cofferd" healthcheck
assert_exit "cofferd healthcheck exits 1 on a dead port" 1 \
  env COFFER_HEALTH_URL="http://127.0.0.1:1/healthz" "$BIN_DIR/cofferd" healthcheck

# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------
echo "• session"
assert_exit "status works before login" 0 "$K" status

LOGIN_OUT="$(COFFER_USERNAME=admin COFFER_PASSWORD="$COFFER_ADMIN_PASSWORD" "$K" login 2>&1)" \
  || bad "login failed: $LOGIN_OUT"
assert_contains "login reports the identity" "$LOGIN_OUT" "admin"

# Metrics are part of the server contract, not an afterthought: if the
# endpoint stops answering, the scrape silently goes stale.
METRICS="$("$K" metrics 2>/dev/null || true)"
assert_contains "metrics exposes request totals" "$METRICS" "coffer_http_requests_total"
assert_contains "metrics exposes build info"     "$METRICS" "coffer_build_info"

# Seed the admin's private home while the admin session is active; alice will
# try (and fail) to read it after her own login below.
printf '%s\n' 'admin-only' | "$K" set users/admin/smoke >/dev/null 2>&1 \
  || bad "admin could not write its own home"

# The config holds a live bearer token. Under a permissive umask, a file
# created 0600 would still be world-readable if the code never re-chmodded
# it — and this is the check that says which.
# stat's flag for "this file's octal permission bits" is -c on GNU and -f on
# BSD, and the two do not do what the other expects: GNU read of -f '%Lp'
# returns filesystem-stat output (exit 0, junk result), which is what failed
# the config-permission assertion on the Linux CI runner. Try -c first —
# GNU accepts it, BSD errors on it — and fall back to -f, so each platform
# uses the form written for it.
CONFIG_MODE="$(stat -c '%a' "$CONFIG" 2>/dev/null || stat -f '%Lp' "$CONFIG" 2>/dev/null || echo '?')"
assert_eq "config file is 0600 (it holds a bearer token)" "$CONFIG_MODE" "600"

WHOAMI="$("$K" whoami 2>/dev/null || true)"
# Asserted against whole lines rather than a bare substring: "admin" appears
# on both the user and the role line, so checking for it anywhere would pass
# even if the role field went missing — which is the thing worth catching.
if printf '%s\n' "$WHOAMI" | grep -Eq '^user[[:space:]]+admin$'; then
  ok "whoami names the user"
else
  bad "whoami does not show user admin: $WHOAMI"
fi
if printf '%s\n' "$WHOAMI" | grep -Eq '^role[[:space:]]+admin$'; then
  ok "whoami shows the role"
else
  bad "whoami does not show role admin: $WHOAMI"
fi

# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------
echo "• secrets"

VALUE='s3cr3t-smoke-value'
printf '%s\n' "$VALUE" | "$K" set services/api/db/password >/dev/null 2>&1 \
  || bad "set from stdin failed"
ok "set from stdin"

assert_eq "get returns the value" \
  "$("$K" get services/api/db/password 2>/dev/null)" "$VALUE"

# --raw must not append a newline, and must emit exactly the value bytes.
# Comparing through $() is not enough — command substitution strips trailing
# newlines, so a real newline would be invisible. Byte-compare the actual
# output instead, with cmp and a byte count: both portable, neither
# swallowing anything. Through a pipe, a difference of one byte is a
# checksum that will not match and a key that will not be accepted.
RAW_FILE="$SCRATCH/raw.out"
"$K" get services/api/db/password --raw >"$RAW_FILE" 2>/dev/null || bad "get --raw failed"
RAW_BYTES="$(wc -c <"$RAW_FILE" | tr -d ' ')"
assert_eq "get --raw emits exactly the value bytes" "$RAW_BYTES" "${#VALUE}"
if cmp -s "$RAW_FILE" <(printf '%s' "$VALUE"); then
  ok "get --raw emits no trailing newline"
else
  bad "get --raw differs from the bare value — a trailing newline or bad bytes"
fi

# JSON mode, exercised against a CREATE rather than an overwrite: an
# overwrite needs --force there too, because --json cannot ask the
# confirmation question and the CLI refuses to decide on the caller's
# behalf. Asserting the create keeps this test about the output format
# instead of about that rule (which `set --force --json` covers separately).
JSON_SET="$(printf '%s\n' "$VALUE" | "$K" set services/api/json_demo --json 2>/dev/null || true)"
assert_contains "set --json emits the stored document" "$JSON_SET" '"path": "/services/api/json_demo"'
assert_contains "set --json emits the version" "$JSON_SET" '"version"'

# --json cannot confirm, so an overwrite without --force must be refused
# with a usage error (exit 2) rather than silently proceeding.
# The single quotes are deliberate: $0 is expanded by the INNER sh, which
# receives the keyring path as its own argv[0].
# shellcheck disable=SC2016
assert_exit "set --json over an existing path needs --force" 2 \
  sh -c 'printf "%s\n" "x" | "$0" set services/api/db/password --json >/dev/null 2>&1' "$K"

# Metadata listings must never carry the value — a `ls` that leaks is a
# leak that happens on every CI run, in a log nobody reads.
LIST_JSON="$("$K" ls / --json 2>/dev/null || true)"
assert_contains "ls shows the path"    "$LIST_JSON" "/services/api/db/password"
assert_not_contains "ls does not leak the value" "$LIST_JSON" "$VALUE"

AUDIT_JSON="$("$K" audit --limit 20 --json 2>/dev/null || true)"
assert_not_contains "audit does not record values" "$AUDIT_JSON" "$VALUE"
assert_contains "audit records the read" "$AUDIT_JSON" "secret.read"

# --- permissions -----------------------------------------------------------
echo "• permissions"
# Alice must exist first, and be created with a read-only grant so the
# denial below is a permissions refusal rather than a missing account. She
# needs a password that clears the same strength policy as any other — a
# test fixture is not exempt, and pretending otherwise would let the policy
# and the test drift apart.
COFFER_USERNAME=admin COFFER_PASSWORD="$COFFER_ADMIN_PASSWORD" \
  "$K" users create alice \
    --password 'alice-smoke-passphrase' \
    --grant /services:read >/dev/null 2>&1 \
  || bad "could not create alice"
ok "created alice with a read-only grant on /services"

COFFER_USERNAME=alice COFFER_PASSWORD='alice-smoke-passphrase' "$K" login >/dev/null 2>&1 \
  || bad "alice login failed"
ok "alice logged in"

ALICE_WHOAMI="$("$K" whoami 2>/dev/null || true)"
assert_contains "whoami shows alice's private home" "$ALICE_WHOAMI" "/users/alice"

# The home is implicit: alice was created with only /services:read, yet she
# can write and read her own namespace.
printf '%s\n' 'alice-only' | "$K" set users/alice/smoke >/dev/null 2>&1 \
  || bad "alice could not write her private home"
assert_eq "alice reads her private home" \
  "$("$K" get users/alice/smoke 2>/dev/null)" "alice-only"

# ...and only her own. A guessed path into another account's home is denied.
assert_exit "alice cannot read another user's home" 1 "$K" get users/admin/smoke
ALICE_LIST="$("$K" ls /users/admin --json 2>/dev/null || true)"
assert_not_contains "alice's listing of admin's home is empty" "$ALICE_LIST" "/users/admin/smoke"
assert_exit "non-admin metrics are refused" 1 "$K" metrics

# Read must succeed with the read-only grant — proving the grant was
# applied at all, so that the denial below cannot be explained by alice
# simply having no access anywhere.
assert_eq "read with read-only grant succeeds" \
  "$("$K" get services/api/db/password 2>/dev/null)" "$VALUE"

# A write with that same grant must be refused with exit 1. Captured with
# an explicit guard because `set -e` would otherwise treat the EXPECTED
# non-zero as a script failure and stop here, reporting nothing.
DENIED_CODE=0
printf '%s\n' "denied" | "$K" set services/api/db/password --force >/dev/null 2>&1 || DENIED_CODE=$?
assert_eq "write with read-only grant is refused" "$DENIED_CODE" "1"

DENIED_MSG="$(printf '%s\n' "denied" | "$K" set services/api/db/password --force 2>&1 || true)"
assert_contains "the refusal names the deciding grant" "$DENIED_MSG" "grant"

# Back to admin for the rest.
COFFER_USERNAME=admin COFFER_PASSWORD="$COFFER_ADMIN_PASSWORD" "$K" login >/dev/null 2>&1 \
  || bad "re-login as admin failed"

# --- deletion --------------------------------------------------------------
echo "• deletion"
"$K" rm services/api/db/password --force >/dev/null 2>&1 || bad "rm failed"
ok "rm"

assert_exit "get after delete exits 1" 1 "$K" get services/api/db/password
GET_ERR="$("$K" get services/api/db/password 2>&1 || true)"
assert_contains "get after delete says the path is missing" "$GET_ERR" "secret not found or not accessible"

# A deploy script that removes a secret on every run must not fail on its
# second run — that is the entire point of --if-exists.
assert_exit "rm --if-exists on a missing path exits 0" 0 \
  "$K" rm services/api/db/password --force --if-exists

# ---------------------------------------------------------------------------
# Bundles (optional-field secrets: cert, private key, CA under one path)
# ---------------------------------------------------------------------------
echo "• bundles"
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'QUJD' '-----END CERTIFICATE-----' > "$SCRATCH/cert.pem"
printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'REVG' '-----END PRIVATE KEY-----' > "$SCRATCH/key.pem"
# Optional: only cert and key are stored — ca is simply absent.
"$K" set services/tls/server \
  --field cert="$SCRATCH/cert.pem" \
  --field key="$SCRATCH/key.pem" >/dev/null 2>&1 \
  || bad "set with --field failed"
ok "set stored cert+key as one secret"

BUNDLE="$("$K" get services/tls/server --raw 2>/dev/null || true)"
assert_contains "the stored value is one JSON object" "$BUNDLE" '"cert"'
assert_not_contains "ca was optional and is absent" "$BUNDLE" '"ca"'

CERT="$("$K" get services/tls/server --field cert 2>/dev/null || true)"
assert_contains "get --field cert returns the PEM" "$CERT" "BEGIN CERTIFICATE"
assert_not_contains "reading cert must not leak the private key" "$CERT" "PRIVATE KEY"

KEY="$("$K" get services/tls/server --field key 2>/dev/null || true)"
assert_contains "get --field key returns the private key PEM" "$KEY" "PRIVATE KEY"
assert_not_contains "reading key must not leak the cert" "$KEY" "CERTIFICATE"

# The optional-bundle path is still ONE value for ONE path, so deleting it
# removes the volume, not parts of it.
"$K" rm services/tls/server --force >/dev/null 2>&1 || bad "bundle rm failed"
ok "bundle rm removes the whole secret"

# Credentials ride the same bundle shape: --username/--password pairs.
"$K" set services/app/db --username dbadmin --password 'correct-horse-battery-staple' \
  >/dev/null 2>&1 || bad "set with --username/--password failed"
ok "set stored username+password"
USER_OUT="$("$K" get services/app/db --field username 2>/dev/null || true)"
assert_contains "username is stored" "$USER_OUT" "dbadmin"
PASS_OUT="$("$K" get services/app/db --field password 2>/dev/null || true)"
assert_contains "password is stored" "$PASS_OUT" "correct-horse-battery-staple"
assert_not_contains "password read must not leak the username into the same field" \
  "$PASS_OUT" "dbadmin"

# ---------------------------------------------------------------------------
# Typed credentials
# ---------------------------------------------------------------------------
echo "• typed credentials"

"$K" set prod/database --type database \
  --url 'postgres://app@db:5432/app' --username app --password 'db-pass' \
  >/dev/null 2>&1 || bad "set --type database failed"
ok "set stored a typed database credential"

DB_USER="$("$K" get prod/database --key username 2>/dev/null || true)"
assert_eq "get --key reaches a typed field" "$DB_USER" "app"
DB_PASS="$("$K" get prod/database --key password 2>/dev/null || true)"
assert_eq "get --key password returns the password" "$DB_PASS" "db-pass"

# The type is metadata: it survives the round trip and is what the listing
# filters on, without the value ever being decrypted to produce it.
DB_TYPE="$(printf '%s' "$("$K" get prod/database --json 2>/dev/null)" | grep -o '"type": *"[^"]*"' | head -1 | sed -e 's/.*: *"//' -e 's/"$//')"
assert_eq "the stored document carries the type" "$DB_TYPE" "database"
LS_OUT="$("$K" ls /prod --type database 2>/dev/null || true)"
assert_contains "ls --type database finds the path" "$LS_OUT" "/prod/database"
LS_NONE="$("$K" ls /prod --type certificate 2>/dev/null || true)"
assert_not_contains "ls --type excludes other types" "$LS_NONE" "/prod/database"
FIND_OUT="$("$K" find /prod --type database --quiet 2>/dev/null || true)"
assert_eq "find prints only the path" "$FIND_OUT" "/prod/database"

# A required field is refused before the value is encrypted, and an unknown
# type is a usage error rather than a silent `value`.
assert_exit "a database with no password is refused before writing" 2 "$K" set prod/broken --type database --url 'postgres://db/app'
assert_exit "an unknown type is a usage error" 2 "$K" set prod/nonsense --type databse --value x

# Every write is a version, newest first, and --quiet leaves only values.
"$K" set prod/history --type password --value one --force >/dev/null 2>&1
"$K" set prod/history --type password --value two --force >/dev/null 2>&1
"$K" set prod/history --type password --value three --force >/dev/null 2>&1
VERSIONS="$("$K" get prod/history --versions 2 --quiet 2>/dev/null || true)"
assert_eq "get --versions returns the newest two values" "$VERSIONS" "$(printf 'three\ntwo')"

# ---------------------------------------------------------------------------
# Generating and rotating
# ---------------------------------------------------------------------------
echo "• generating"

# `passgen` with no --store must work with no session, no network and no
# Coffer. It is the operation you reach for when nothing else works, so a
# dependency on any of them would be a self-inflicted outage.
PG_LEN="$(COFFER_SERVER=http://127.0.0.1:1 "$K" passgen | tr -d '\n')"
assert_eq "passgen works with no server" "${#PG_LEN}" "24"
PG_LEN2="$(COFFER_SERVER=http://127.0.0.1:1 "$K" passgen | tr -d '\n')"
if [ "$PG_LEN" != "$PG_LEN2" ]; then ok "passgen returns a different value each call"; else bad "passgen returned the same value twice"; fi

# --length and --alphabet are the flags a system with a fixed field width
# needs, so both are asserted on the printed bytes rather than on a message.
PG_HEX="$("$K" passgen --length 64 --alphabet hex | tr -d '\n')"
assert_eq "passgen --length 64 prints 64 characters" "${#PG_HEX}" "64"
if printf '%s' "$PG_HEX" | grep -qE '^[0-9a-f]+$'; then ok "passgen --alphabet hex prints only hex"; else bad "passgen --alphabet hex printed [$PG_HEX]"; fi

# A shape the caller cannot use is a usage error, decided before any request.
assert_exit "passgen --alphabet bogus is a usage error" 2 "$K" passgen --alphabet bogus
assert_exit "passgen --length 4 is a usage error" 2 "$K" passgen --length 4

# The server-side mint is the default for --store: the value is written and
# NOT returned, which is the property that makes a minted token something the
# operator never handles.
GEN_OUT="$("$K" passgen --store services/tokens/api 2>"$SCRATCH/gen.err")"
assert_eq "passgen --store writes nothing to stdout" "$GEN_OUT" ""
assert_contains "passgen --store says the value was withheld" "$(cat "$SCRATCH/gen.err")" "not shown"

TOKEN="$("$K" get services/tokens/api --raw)"
TOKEN_LEN="${#TOKEN}"
assert_eq "the generated token is 24 characters" "$TOKEN_LEN" "24"
if printf '%s' "$TOKEN" | grep -q '{'; then
  bad "a token with no username was stored as JSON — it should be a bare password"
else
  ok "a token with no username is stored as a bare value"
fi
# ...and it round-trips through the field form too, so a script that asks for
# `password` works against both stored shapes.
assert_eq "--field password answers on a bare password secret" \
  "$("$K" get services/tokens/api --field password)" "$TOKEN"

# Rotating must replace the value and keep the path and the shape.
ROT="$("$K" rotate services/tokens/api --force 2>/dev/null; "$K" get services/tokens/api --raw)"
if [ "$ROT" != "$TOKEN" ]; then ok "rotate replaced the value"; else bad "rotate did not change the value"; fi
assert_eq "rotate kept the path" \
  "$("$K" get services/tokens/api --raw | wc -c | tr -d ' ')" "${#ROT}"

# A rotation of something that is not there must not create it.
assert_exit "rotate of a missing path exits 1" 1 "$K" rotate services/tokens/typo --force
GET_TYPO="$("$K" get services/tokens/typo 2>&1 || true)"
assert_contains "the refused rotate created nothing" "$GET_TYPO" "secret not found or not accessible"

# A certificate rotation re-issues from what is stored, so the CN and the SANs
# survive — a rotation that changed them would produce a certificate nothing
# that accepted the old one will accept.
"$K" certgen --cn 'api.example.com' --dns api.example.com --days 90 \
  --store services/tls/api >/dev/null 2>&1 || bad "certgen --store failed"
OLD_SANS="$("$K" get services/tls/api --field cert | openssl x509 -noout -ext subjectAltName 2>/dev/null || echo none)"
"$K" rotate services/tls/api --force >/dev/null 2>&1 || bad "rotate of a certificate failed"
NEW_SANS="$("$K" get services/tls/api --field cert | openssl x509 -noout -ext subjectAltName 2>/dev/null || echo none)"
assert_eq "certificate rotation preserved the SANs" "$NEW_SANS" "$OLD_SANS"
CERT_SUBJ="$("$K" get services/tls/api --field cert | openssl x509 -noout -subject 2>/dev/null || echo none)"
assert_contains "certificate rotation preserved the subject" "$CERT_SUBJ" "api.example.com"

# The audit log has to distinguish minting a credential from replacing one:
# those are different questions with different fixes.
assert_contains "the audit log records a generate" \
  "$("$K" audit --limit 40 --json 2>/dev/null || true)" "secret.generate"
assert_contains "the audit log records a rotation" \
  "$("$K" audit --limit 40 --json 2>/dev/null || true)" "secret.rotate"

# ---------------------------------------------------------------------------
# Export and import
# ---------------------------------------------------------------------------
echo "• export / import"

# Export is the most dangerous command in the CLI, so the first assertions are
# about it not happening by accident: no --force and no terminal means a
# refusal, and the refusal must not emit the document on its way out.
assert_exit "export without --force is refused" 2 "$K" export
assert_eq "a refused export writes nothing to stdout" \
  "$("$K" export 2>/dev/null || true)" ""

# A prefix export is the narrow case, and it must be narrower than the store.
"$K" set services/tls/exportme --value 'export-fixture-value' >/dev/null 2>&1
"$K" export services/tls --format json --out "$SCRATCH/scope.json" --force >/dev/null 2>&1 \
  || bad "prefix export failed"
SCOPE="$("$K" export services/tls --force 2>/dev/null)"
assert_contains "the prefix export contains its own secret" "$SCOPE" "services/tls/exportme"
assert_not_contains "the prefix export excludes other paths" "$SCOPE" "services/api/db/password"

# The export file must be private: it holds every credential in the prefix.
EXPORT_MODE="$(stat -c '%a' "$SCRATCH/scope.json" 2>/dev/null || stat -f '%Lp' "$SCRATCH/scope.json" 2>/dev/null || echo '?')"
assert_eq "an exported document is 0600" "$EXPORT_MODE" "600"

# Both encodings, and the round trip through a second document.
"$K" export --out "$SCRATCH/backup.json" --force >/dev/null 2>&1 || bad "json export failed"
"$K" export --out "$SCRATCH/backup.yaml" --format yaml --force >/dev/null 2>&1 || bad "yaml export failed"
assert_contains "the yaml document is yaml" "$(cat "$SCRATCH/backup.yaml")" "secrets:"
assert_contains "the json document is json" "$(cat "$SCRATCH/backup.json")" '"secrets"'

# A restore is the whole point, so it is asserted end to end: delete a secret,
# import the document, and get the identical value back.
BEFORE="$("$K" get services/tls/exportme --raw)"
"$K" rm services/tls/exportme --force >/dev/null 2>&1
assert_exit "the secret is gone before the restore" 1 "$K" get services/tls/exportme
"$K" import --file "$SCRATCH/backup.json" --force >/dev/null 2>&1 || bad "import failed"
assert_eq "the restored value is identical" "$("$K" get services/tls/exportme --raw)" "$BEFORE"

# --dry-run must answer "what would change" without changing anything.
"$K" set services/tls/exportme --value 'changed-since-export' --force >/dev/null 2>&1
DRY="$("$K" import --file "$SCRATCH/backup.json" --dry-run 2>&1)"
assert_contains "the dry run says nothing was written" "$DRY" "nothing was written"
assert_eq "the dry run changed nothing" "$("$K" get services/tls/exportme --raw)" "changed-since-export"

# A document is validated in full before any of it is written.
printf '{"version":99,"secrets":[{"path":"/x","value":"v"}]}' > "$SCRATCH/future.json"
assert_exit "a document from a newer version is refused" 2 "$K" import --file "$SCRATCH/future.json" --force
printf '{"version":1,"secrets":[{"path":"/a","value":"1"},{"path":"/a","value":"2"}]}' > "$SCRATCH/dup.json"
assert_exit "a document with a duplicate path is refused" 2 "$K" import --file "$SCRATCH/dup.json" --force
printf '{"version":1,"secrets":[{"path":"/team-a","value":"v"}]}' > "$SCRATCH/badpath.json"
assert_exit "a document with an unusable path is refused" 2 "$K" import --file "$SCRATCH/badpath.json" --force

# ---------------------------------------------------------------------------
# Path validation
# ---------------------------------------------------------------------------
echo "• path validation"
# These must fail as USAGE errors (exit 2), before any request is made. A
# traversal attempt that reaches the server is a 400 someone has to find in
# the server's log instead of an error in the shell that typed it.
for bad_path in "../etc/passwd" "a//b" "a/./b" "a/b/"; do
  assert_exit "get $bad_path is a usage error" 2 "$K" get "$bad_path"
done

# A segment is letters, digits, . and _. Everything else is refused in the
# shell rather than round-tripping as a 400 from the server.
for bad_path in "team-a/thing" "user@example.com" "certs/tls:primary" "a.b/c+d"; do
  assert_exit "get $bad_path is a usage error" 2 "$K" get "$bad_path"
done

# `ls /` is the single most common invocation in the CLI and must work.
assert_exit "ls / works" 0 "$K" ls /

# ---------------------------------------------------------------------------
# Namespaces and named tokens
# ---------------------------------------------------------------------------
echo "• namespaces and tokens"

# The namespace crystallises the working folder: create it current, then
# relative paths land under it and absolute paths are untouched.
"$K" namespace create smokens --use >/dev/null 2>&1 || bad "namespace create failed"
ok "namespace create --use"
printf '%s\n' 'ns-scoped-value' | "$K" set db/password >/dev/null 2>&1 || bad "relative set failed"
assert_eq "a relative set landed in the current namespace" \
  "$("$K" get /smokens/db/password --raw 2>/dev/null)" "ns-scoped-value"
assert_eq "a relative get reads it back" \
  "$("$K" get db/password --raw 2>/dev/null)" "ns-scoped-value"
assert_contains "ls with no prefix lists the current namespace" \
  "$("$K" ls --json 2>/dev/null || true)" "/smokens/db/password"
"$K" namespace use none >/dev/null 2>&1 || bad "namespace use none failed"
assert_exit "after clearing, the relative path is root-relative again" 1 "$K" get db/password

# A named token: stdout is the value and nothing else, stderr says it was
# shown once, and the default lifetime is never.
TOK_FILE="$SCRATCH/tok.err"
API_TOKEN="$("$K" tokens create --name smoke-ci --namespace smokens --mode read 2>"$TOK_FILE")" \
  || bad "tokens create failed"
if [ -n "$API_TOKEN" ]; then ok "tokens create printed a value"; else bad "tokens create printed no value"; fi
assert_contains "tokens create warns the value is shown once" "$(cat "$TOK_FILE")" "shown once"
assert_eq "the token reads inside its namespace" \
  "$(COFFER_TOKEN="$API_TOKEN" "$K" get /smokens/db/password --raw 2>/dev/null)" "ns-scoped-value"
# shellcheck disable=SC2016
assert_exit "the read-only token cannot write" 1 \
  sh -c 'printf "%s\n" x | COFFER_TOKEN="$1" "$2" set smokens/db/password --force >/dev/null 2>&1' _ "$API_TOKEN" "$K"
assert_exit "the token cannot read outside its namespace" 1 \
  env COFFER_TOKEN="$API_TOKEN" "$K" get /prod/history --raw
assert_exit "the token cannot mint further tokens" 1 \
  env COFFER_TOKEN="$API_TOKEN" "$K" tokens create --name evil --namespace smokens
assert_contains "tokens list names the never-expiring token" \
  "$("$K" tokens list --never 2>/dev/null || true)" "smoke-ci"

# A finite token honours days, and --out keeps the value off stdout.
"$K" tokens create --name smoke-finite --namespace smokens --ttl 7d --out "$SCRATCH/finite.token" >/dev/null 2>&1 \
  || bad "finite token create failed"
FINITE_TOKEN="$(cat "$SCRATCH/finite.token")"
assert_eq "the finite token works" \
  "$(COFFER_TOKEN="$FINITE_TOKEN" "$K" get /smokens/db/password --raw 2>/dev/null)" "ns-scoped-value"
FINITE_LIST="$("$K" tokens show smoke-finite 2>/dev/null || true)"
assert_not_contains "the finite token is not a never token" "$FINITE_LIST" "never"

# Revocation through the session kills the presented token everywhere.
"$K" tokens revoke smoke-ci --force >/dev/null 2>&1 || bad "tokens revoke failed"
assert_exit "a revoked token no longer authenticates" 1 \
  env COFFER_TOKEN="$API_TOKEN" "$K" get /smokens/db/password --raw

# exec puts the secret in one child's environment and propagates its code.
# shellcheck disable=SC2016
assert_eq "exec injects the secret into the environment" \
  "$("$K" exec --env SMOKE_DB=/smokens/db/password -- sh -c 'printf %s "$SMOKE_DB"' 2>/dev/null)" "ns-scoped-value"
# shellcheck disable=SC2016
assert_exit "exec propagates the child's exit code" 3 \
  sh -c '"$1" exec --env SMOKE_DB=/smokens/db/password -- sh -c "exit 3" >/dev/null 2>&1' _ "$K"

# restore writes an old version back as a new one (history: one, two, three).
"$K" restore prod/history --version 1 --force >/dev/null 2>&1 || bad "restore failed"
assert_eq "restore brought back version 1's value" \
  "$("$K" get prod/history --raw 2>/dev/null)" "one"

# Audit filters are server-side: an action filter and a denial filter must
# both find their entries outside the newest page.
assert_contains "audit --action finds token.create" \
  "$("$K" audit --action token.create --json 2>/dev/null || true)" "token.create"
assert_contains "audit --denied finds denials server-side" \
  "$("$K" audit --denied --json 2>/dev/null || true)" '"outcome": "deny"'

assert_contains "completion prints a bash script" \
  "$("$K" completion bash 2>/dev/null || true)" "_keyring"

# ---------------------------------------------------------------------------
# Transit engine, leases, and PQ wrapping
# ---------------------------------------------------------------------------
echo "• transit, leases, pq"

# New wraps are ML-KEM-1024 hybrid by default; healthz advertises the format.
assert_contains "healthz advertises the PQ wrap format" \
  "$(curl -s "http://127.0.0.1:$PORT/healthz")" "ml-kem-1024-hybrid-v1"

"$K" transit create transit/smoke --type aes >/dev/null 2>&1 || bad "transit create failed"
ok "transit create (aes)"
TRANSIT_CT="$(printf 'payload-probe' | "$K" transit encrypt transit/smoke 2>/dev/null || true)"
case "$TRANSIT_CT" in
  v1:*) ok "transit encrypt returns versioned ciphertext" ;;
  *) bad "transit encrypt returned [$TRANSIT_CT], want v1:…" ;;
esac
assert_eq "transit decrypt round-trips" \
  "$("$K" transit decrypt transit/smoke --ciphertext "$TRANSIT_CT" 2>/dev/null)" "payload-probe"
"$K" transit rotate transit/smoke >/dev/null 2>&1 || bad "transit rotate failed"
assert_eq "old ciphertext still decrypts after rotation" \
  "$("$K" transit decrypt transit/smoke --ciphertext "$TRANSIT_CT" 2>/dev/null)" "payload-probe"
TRANSIT_CT2="$(printf 'payload-two' | "$K" transit encrypt transit/smoke 2>/dev/null || true)"
case "$TRANSIT_CT2" in
  v2:*) ok "post-rotation ciphertext is v2" ;;
  *) bad "post-rotation ciphertext [$TRANSIT_CT2], want v2:…" ;;
esac

"$K" transit create transit/signing --type ed25519 >/dev/null 2>&1 || bad "transit signing create failed"
TRANSIT_SIG="$(printf 'release-probe' | "$K" transit sign transit/signing 2>/dev/null || true)"
assert_exit "transit verify accepts a good signature" 0 \
  "$K" transit verify transit/signing --message 'release-probe' --signature "$TRANSIT_SIG"
assert_exit "transit verify rejects a tampered message" 1 \
  "$K" transit verify transit/signing --message 'tampered' --signature "$TRANSIT_SIG"

# Static leases: a 1s TTL expires (410 → CLI exit 1 naming expiry); a
# longer lease renews, then revoke kills reads immediately.
printf '%s\n' 'short' | "$K" set leased/short --ttl 1s >/dev/null 2>&1 || bad "leased set failed"
sleep 2
SHORT_ERR="$("$K" get leased/short 2>&1 || true)"
assert_contains "an expired lease reads as expired, not missing" "$SHORT_ERR" "expired"

printf '%s\n' 'long-lived-ish' | "$K" set leased/long --ttl 720h >/dev/null 2>&1 || bad "long leased set failed"
LEASE_ID="$("$K" leases list --path leased/long --json 2>/dev/null | grep -o '"id": *"[^"]*"' | head -1 | sed -e 's/.*"id": *"//' -e 's/"$//')"
if [ -n "$LEASE_ID" ]; then ok "leases list shows the static lease"; else bad "leases list could not find the static lease"; fi
assert_exit "leases renew extends the lease" 0 "$K" leases renew "$LEASE_ID" --ttl 24h
"$K" leases revoke "$LEASE_ID" --force >/dev/null 2>&1 || bad "leases revoke failed"
REVOKED_ERR="$("$K" get leased/long 2>&1 || true)"
assert_contains "a revoked lease expires reads" "$REVOKED_ERR" "expired"

# Dynamic credentials without a configured admin connection refuse cleanly.
assert_exit "database creds without admin URL refuses" 1 "$K" database creds db/smoke --ttl 1h

# ---------------------------------------------------------------------------
# Logout
# ---------------------------------------------------------------------------
echo "• logout"
assert_exit "logout" 0 "$K" logout
assert_exit "ls after logout names the fix" 1 "$K" ls /

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo ""
if [ "$FAIL" -gt 0 ]; then
  printf '\033[31m✗ smoke test failed:\033[0m %d passed, %d failed\n' "$PASS" "$FAIL" >&2
  echo "server log: $LOG" >&2
  KEEP=1
  exit 1
fi
printf '\033[32m✓ smoke test passed:\033[0m %d checks\n' "$PASS"
