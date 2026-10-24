package cli

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// passgen
// ---------------------------------------------------------------------------

// Generating a password has to work with no session, no network and no
// Coffer. It is the operation you reach for when nothing else works, so a
// dependency on any of them would be a self-inflicted outage.
func TestPassgenOfflineNeedsNoServer(t *testing.T) {
	e := newEnv(t)
	// Deliberately not logged in, and pointed at a port nothing is listening
	// on — `passgen` with no --store must not touch the network at all.
	t.Setenv("COFFER_SERVER", "http://127.0.0.1:1")

	value := strings.TrimSpace(mustGet(t, e, "passgen"))
	if len(value) != 24 {
		t.Errorf("passgen printed %d characters, want the 24-character default", len(value))
	}
	for _, r := range value {
		if strings.ContainsRune(" \t\n", r) {
			t.Fatalf("passgen printed %q, which contains whitespace", value)
		}
	}

	// Two calls must differ. Cheap, and the only assertion here that would
	// notice a seeded or constant generator.
	second := strings.TrimSpace(mustGet(t, e, "passgen"))
	if second == value {
		t.Error("two passgen calls returned the same value")
	}
}

func TestPassgenLengthAndAlphabet(t *testing.T) {
	e := newEnv(t)

	for _, n := range []int{12, 16, 24, 32, 64, 128, 512} {
		got := strings.TrimSpace(mustGet(t, e, "passgen", "--length", strconv.Itoa(n)))
		if len(got) != n {
			t.Errorf("passgen --length %d printed %d characters", n, len(got))
		}
	}
	// The short alias, because a script is what uses --length.
	if got := strings.TrimSpace(mustGet(t, e, "passgen", "-L", "40")); len(got) != 40 {
		t.Errorf("passgen -L 40 printed %d characters", len(got))
	}

	// hex must be hex: this is the alphabet a caller picks when something
	// validates the output against a pattern.
	hexOut := strings.TrimSpace(mustGet(t, e, "passgen", "--alphabet", "hex", "--length", "64"))
	for _, r := range hexOut {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatalf("passgen --alphabet hex produced %q", r)
		}
	}
}

func TestPassgenRejectsBadShapes(t *testing.T) {
	e := newEnv(t)
	cases := [][]string{
		{"passgen", "--alphabet", "hexo"},
		{"passgen", "--length", "4"},
		{"passgen", "--length", "2000"},
		{"passgen", "--length", "-1"},
		{"passgen", "--symbols", "--alphabet", "hex"},
		{"passgen", "--store", "/tokens/api", "--alphabet", "nonsense"},
		{"passgen", "extra-arg"},
	}
	for _, args := range cases {
		code, _, stderr := e.run(args...)
		if code != 2 {
			t.Errorf("keyring %s = exit %d, want 2 (decided before any request)\nstderr: %s",
				strings.Join(args, " "), code, stderr)
		}
	}
}

// The default for --store is that the SERVER mints it. This is the assertion
// that keeps that true: the value is not in the response, and what lands in
// the store is a bare password.
func TestPassgenStoreDoesNotShowTheValueByDefault(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	stdout, stderr := e.mustRun("passgen", "--store", "/tokens/api")
	if strings.TrimSpace(stdout) != "" {
		t.Errorf("stdout = %q, want nothing — the value was never displayed", stdout)
	}
	// Silence would be indistinguishable from a broken command, so the
	// confirmation has to say a value exists and was withheld.
	if !strings.Contains(stderr, "/tokens/api") {
		t.Errorf("stderr = %q, want it to name the path that was written", stderr)
	}
	if !strings.Contains(stderr, "not shown") {
		t.Errorf("stderr = %q, want it to say the value was not shown", stderr)
	}

	value := storedValue(t, e, "/tokens/api")
	if strings.HasPrefix(value, "{") {
		t.Errorf("stored value = %.40s, want a bare password and not a JSON bundle", value)
	}
	if len(value) != 24 {
		t.Errorf("stored value is %d characters, want 24", len(value))
	}
}

func TestPassgenStoreShowPrintsTheValue(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	shown := strings.TrimSpace(mustGet(t, e, "passgen", "--store", "/tokens/api", "--show"))
	if len(shown) != 24 {
		t.Fatalf("stdout = %q (%d chars), want the 24-character value", shown, len(shown))
	}
	// What was shown must be what was stored, or --show is a lie.
	if storedValue(t, e, "/tokens/api") != shown {
		t.Errorf("the shown value is not what was stored")
	}
}

func TestPassgenStoreWithUsernameStoresABundle(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	shown := strings.TrimSpace(mustGet(t, e, "passgen", "--store", "/prod/db",
		"--username", "app", "--length", "32", "--show"))

	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "username")); got != "app" {
		t.Errorf("username = %q, want app", got)
	}
	password := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "password"))
	if password != shown {
		t.Errorf("password = %q, want the value that was shown (%q)", password, shown)
	}
	// Reading the password must not drag the username out with it, or a
	// script assigning it to one variable gets two.
	if strings.Contains(password, "app") {
		t.Error("reading the password field also returned the username")
	}
}

// --local is the path where the value crosses the network. It must store the
// same shape the remote path does, or which one you used becomes part of how
// you have to read the secret back.
func TestPassgenLocalStoresTheSameShape(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	shown := strings.TrimSpace(mustGet(t, e, "passgen", "--store", "/tokens/api",
		"--local", "--show", "--length", "16"))
	if len(shown) != 16 {
		t.Errorf("--local --show printed %d characters, want 16", len(shown))
	}
	if storedValue(t, e, "/tokens/api") != shown {
		t.Error("the value shown by --local is not what was stored")
	}

	e.mustRun("passgen", "--store", "/tokens/remote")
	e.mustRun("passgen", "--store", "/tokens/local", "--local")
	remote, local := storedValue(t, e, "/tokens/remote"), storedValue(t, e, "/tokens/local")
	if strings.HasPrefix(remote, "{") != strings.HasPrefix(local, "{") {
		t.Errorf("the two paths disagree about shape: remote=%.20s local=%.20s", remote, local)
	}
}

func TestPassgenNoteIsStored(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("passgen", "--store", "/tokens/api", "-n", "for the ingest worker")
	if got := mustGet(t, e, "ls", "/tokens", "--json"); !strings.Contains(got, "for the ingest worker") {
		t.Errorf("ls --json = %s, want the note", got)
	}
}

// passgen --store over an existing value is refused unless told to replace it,
// and --force works whether or not the path is already there.
func TestPassgenStoreRefusesToReplace(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	first := strings.TrimSpace(mustGet(t, e, "passgen", "--store", "/tokens/api", "--show"))

	if code, _, stderr := e.run("passgen", "--store", "/tokens/api"); code != 2 {
		t.Errorf("passgen --store over an existing path = exit %d, want 2; stderr %q", code, stderr)
	}
	if storedValue(t, e, "/tokens/api") != first {
		t.Error("the refused store replaced the value anyway")
	}

	e.mustRun("passgen", "--store", "/tokens/api", "--force", "--show")
	if storedValue(t, e, "/tokens/api") == first {
		t.Error("--force did not replace the value")
	}
	// --force on a path that does not exist yet must CREATE, not send
	// "replace this" for something that is not there. The server refuses
	// that, and the CLI has to pass it along faithfully.
	if code, _, stderr := e.run("passgen", "--store", "/tokens/fresh", "--force"); code != 0 {
		t.Errorf("passgen --store --force on a new path = exit %d, want 0; stderr %q", code, stderr)
	}
}

// ---------------------------------------------------------------------------
// set --generate
// ---------------------------------------------------------------------------

func TestSetGenerate(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	stdout, stderr := e.mustRun("set", "/tokens/service", "--generate", "--length", "40", "--alphabet", "hex")
	value := strings.TrimSpace(stdout)
	if len(value) != 40 {
		t.Errorf("set --generate printed %d characters, want 40", len(value))
	}
	for _, r := range value {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatalf("set --generate --alphabet hex produced %q", r)
		}
	}
	// The confirmation is commentary and must not end up in the captured
	// value, or `PASS=$(keyring set /x --generate)` captures two things.
	if strings.Contains(value, "saved") {
		t.Errorf("stdout = %q, want only the value", value)
	}
	if !strings.Contains(stderr, "/tokens/service") {
		t.Errorf("stderr = %q, want the confirmation", stderr)
	}
	if storedValue(t, e, "/tokens/service") != value {
		t.Error("the value printed by set --generate is not what was stored")
	}
}

// --password on its own is the shape of a credential with no username: an
// API token, a webhook signing secret, anything that authenticates by
// possession alone. Storing the bare password is what lets its consumer read
// the value without unwrapping JSON.
func TestSetPasswordAloneStoresABarePassword(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("set", "/tokens/webhook", "--password", "a-shared-secret-value")

	if got := strings.TrimSpace(mustGet(t, e, "get", "/tokens/webhook", "--raw")); got != "a-shared-secret-value" {
		t.Errorf("--raw = %q, want the password with no JSON around it", got)
	}
	// --field password answers too, so a script that asks for the field works
	// against both stored shapes.
	if got := strings.TrimSpace(mustGet(t, e, "get", "/tokens/webhook", "--field", "password")); got != "a-shared-secret-value" {
		t.Errorf("--field password = %q, want the password", got)
	}
	// But it must not claim to have a username.
	if code, _, _ := e.run("get", "/tokens/webhook", "--field", "username"); code != 2 {
		t.Error("a bare password secret answered --field username")
	}
}

func TestSetSourceExclusivity(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	cases := [][]string{
		{"set", "/x", "--generate", "--value", "v"},
		{"set", "/x", "--generate", "--username", "u", "--password", "p"},
		{"set", "/x", "--generate", "--file", "/dev/null"},
		{"set", "/x", "--username", "u"},
		{"set", "/x", "--length", "40"},
		{"set", "/x", "--alphabet", "hex"},
		{"set", "/x", "--symbols"},
	}
	for _, args := range cases {
		if code, _, _ := e.run(args...); code != 2 {
			t.Errorf("keyring %s = exit %d, want 2", strings.Join(args, " "), code)
		}
	}
}

// ---------------------------------------------------------------------------
// rotate: passwords
// ---------------------------------------------------------------------------

func TestRotateBarePassword(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("passgen", "--store", "/tokens/api")

	before := storedValue(t, e, "/tokens/api")
	_, stderr := e.mustRun("rotate", "/tokens/api", "--show", "--force")
	after := storedValue(t, e, "/tokens/api")

	if after == before {
		t.Error("rotate did not change the value")
	}
	if len(after) != 24 {
		t.Errorf("rotated value is %d characters, want 24", len(after))
	}
	// Still a bare string: a rotation must not reshape the value, or every
	// consumer of it has to be updated at the same moment.
	if strings.HasPrefix(after, "{") {
		t.Error("rotating a bare password produced a bundle")
	}
	if !strings.Contains(stderr, "/tokens/api") {
		t.Errorf("stderr = %q, want the confirmation", stderr)
	}
}

func TestRotateHonoursLength(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("passgen", "--store", "/tokens/api")

	e.mustRun("rotate", "/tokens/api", "--force", "--length", "64", "--alphabet", "hex")
	value := storedValue(t, e, "/tokens/api")
	if len(value) != 64 {
		t.Fatalf("rotated value is %d characters, want 64", len(value))
	}
	for _, r := range value {
		if !strings.ContainsRune("0123456789abcdef", r) {
			t.Fatalf("--alphabet hex produced %q", r)
		}
	}
}

// The server replaces a whole value; it cannot be asked for "a new password
// inside this bundle". So rotating a username+password bundle server-side
// would discard the username, and the service would stop authenticating with
// nothing pointing here. Refusing, and naming the flag that works, is the
// only honest answer.
func TestRotateUsernameBundleServerSideIsRefused(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("passgen", "--store", "/prod/db", "--username", "app")

	code, _, stderr := e.run("rotate", "/prod/db")
	if code != 2 {
		t.Fatalf("rotating a username bundle server-side = exit %d, want 2 (a usage error)", code)
	}
	if !strings.Contains(stderr, "--local") {
		t.Errorf("stderr = %q, want it to name the flag that does work", stderr)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "username")); got != "app" {
		t.Errorf("username = %q after the refusal, want app — the value changed anyway", got)
	}
}

// The bundle case is the one that loses data if it is wrong: replacing
// {"username","password"} with a bare string destroys a username nobody asked
// to lose.
func TestRotateLocalKeepsTheUsername(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("passgen", "--store", "/prod/db", "--username", "app")
	before := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "password"))

	e.mustRun("rotate", "/prod/db", "--local", "--force")
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "username")); got != "app" {
		t.Errorf("username = %q, want app", got)
	}
	mid := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "password"))
	if mid == before {
		t.Error("a local rotate did not change the password")
	}

	e.mustRun("rotate", "/prod/db", "--local", "--show", "--force")
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "username")); got != "app" {
		t.Errorf("username = %q after the second rotate, want app", got)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "password")); got == mid {
		t.Error("the second rotate did not change the password")
	}
}

// A bundle may hold fields this command knows nothing about. A rotation
// rebuilds the two it cares about and carries the rest across.
func TestRotateLocalKeepsOtherBundleFields(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	value, err := encodeBundle(map[string]string{
		"username": "app", "password": "original-password", "tenant": "acme",
	})
	if err != nil {
		t.Fatal(err)
	}
	e.mustRun("set", "/prod/db", "--value", value)

	e.mustRun("rotate", "/prod/db", "--local", "--force")
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "username")); got != "app" {
		t.Errorf("username = %q, want app", got)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "tenant")); got != "acme" {
		t.Errorf("tenant = %q, want acme — an unrelated field was dropped", got)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/db", "--field", "password")); got == "original-password" {
		t.Error("the password did not change")
	}
}

// rotate is for existing values. Creating one by typo is how you end up with
// two credentials and use neither.
func TestRotateRefusesAMissingPath(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	code, _, stderr := e.run("rotate", "/tokens/typo")
	if code != 1 {
		t.Fatalf("rotating a missing path = exit %d, want 1 (the server said no)", code)
	}
	if !strings.Contains(stderr, "passgen") {
		t.Errorf("stderr = %q, want it to name the command that creates a value", stderr)
	}
	if _, _, stderr := e.run("get", "/tokens/typo"); !strings.Contains(stderr, "secret not found or not accessible (access denied)") {
		t.Errorf("the refused rotate created the secret: %q", stderr)
	}
}

func TestRotateRejectsBadFlags(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("passgen", "--store", "/tokens/api")

	cases := [][]string{
		{"rotate"},
		{"rotate", "/tokens/api", "extra"},
		{"rotate", "/tokens/api", "--kind", "nonsense"},
		{"rotate", "/tokens/api", "--length", "4"},
		{"rotate", "/tokens/api", "--alphabet", "nope"},
		{"rotate", "/tokens/api", "--ca-path", "/tls/ca", "--ca-cert", "ca.pem"},
	}
	for _, args := range cases {
		if code, _, _ := e.run(args...); code != 2 {
			t.Errorf("keyring %s = exit %d, want 2", strings.Join(args, " "), code)
		}
	}
}

// The confirmation rule every other destructive command here follows: no TTY,
// no confirmation, no change. A rotation with nobody to ask is not a rotation.
func TestRotateNeedsConfirmation(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("passgen", "--store", "/tokens/api", "--show")
	original := storedValue(t, e, "/tokens/api")

	if code, _, _ := e.run("rotate", "/tokens/api"); code != 2 {
		t.Error("rotate without --force should be refused when there is no terminal to ask")
	}
	if storedValue(t, e, "/tokens/api") != original {
		t.Error("an unconfirmed rotation changed the value")
	}

	e.mustRun("rotate", "/tokens/api", "--force")
	if storedValue(t, e, "/tokens/api") == original {
		t.Error("--force did not rotate")
	}
}

// ---------------------------------------------------------------------------
// rotate: certificates
// ---------------------------------------------------------------------------

func TestRotateCertificateKeepsItsParameters(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	e.mustRun("certgen", "--cn", "api.example.com",
		"--dns", "api.example.com", "--dns", "alt.example.com",
		"--ip", "10.0.0.1", "--days", "90", "--store", "/prod/tls/api")

	oldCert := mustGet(t, e, "get", "/prod/tls/api", "--field", "cert")
	oldKey := mustGet(t, e, "get", "/prod/tls/api", "--field", "key")

	_, stderr := e.mustRun("rotate", "/prod/tls/api", "--force")
	if !strings.Contains(stderr, "api.example.com") {
		t.Errorf("stderr = %q, want it to report the parameters it re-issued with", stderr)
	}

	newCert := mustGet(t, e, "get", "/prod/tls/api", "--field", "cert")
	newKey := mustGet(t, e, "get", "/prod/tls/api", "--field", "key")

	// The subject and the SANs must survive, or the rotation produces a
	// certificate nothing that accepted the old one will accept.
	if got := certSubject(t, newCert); !strings.Contains(got, "CN=api.example.com") {
		t.Errorf("subject = %q, want CN=api.example.com", got)
	}
	for _, san := range []string{"DNS:api.example.com", "DNS:alt.example.com", "IPAddress:10.0.0.1"} {
		if !strings.Contains(certSANs(t, newCert), san) {
			t.Errorf("SAN %q missing from the rotated certificate", san)
		}
	}

	// A new key, or the rotation is a no-op for anyone holding the old one.
	if newKey == oldKey {
		t.Error("the rotated certificate reuses the old private key")
	}
	if oldCert == newCert {
		t.Error("the rotated certificate is byte-identical to the old one")
	}

	// The validity period is recovered as a LIFETIME, not as an expiry, so a
	// rotation produces a certificate that is valid now rather than one that
	// expired last week.
	parsed := parseCert(t, newCert)
	if days := int(parsed.NotAfter.Sub(parsed.NotBefore).Hours() / 24); days < 89 || days > 91 {
		t.Errorf("rotated certificate is valid for %d days, want about 90", days)
	}
	if !parsed.NotAfter.After(time.Now()) {
		t.Error("the rotated certificate is already expired")
	}
}

func TestRotateCertificateOverrides(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("certgen", "--cn", "api.example.com", "--dns", "api.example.com",
		"--days", "365", "--store", "/prod/tls/api")

	e.mustRun("rotate", "/prod/tls/api", "--force", "--days", "30", "--dns", "new.example.com", "--key-type", "ecdsa")
	cert := mustGet(t, e, "get", "/prod/tls/api", "--field", "cert")

	sans := certSANs(t, cert)
	if !strings.Contains(sans, "new.example.com") {
		t.Errorf("SANs = %q, want the override", sans)
	}
	// --dns REPLACES rather than merging, or a hostname could never be
	// removed — and removing one is a normal reason to re-issue.
	if strings.Contains(sans, "api.example.com") {
		t.Errorf("SANs = %q — --dns should replace the list, not add to it", sans)
	}
	if got := parseCert(t, cert).PublicKeyAlgorithm.String(); got != "ECDSA" {
		t.Errorf("key algorithm = %q, want ECDSA", got)
	}
	if days := int(parseCert(t, cert).NotAfter.Sub(parseCert(t, cert).NotBefore).Hours() / 24); days < 29 || days > 31 {
		t.Errorf("rotated certificate is valid for %d days, want about 30", days)
	}
}

// A self-signed certificate is usable as a CA. Without KeyUsageCertSign it is
// marked one, signs nothing, and the chain fails at the leaf with the leaf
// being innocent — the worst direction for a certificate bug to fail in.
func TestGeneratedCASignsAChainThatVerifies(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	dir := t.TempDir()
	caCert, caKey := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	e.mustRun("certgen", "--cn", "Coffer Test CA", "--days", "3650",
		"--out-cert", caCert, "--out-key", caKey)

	caPEM := readFile(t, caCert)
	if !strings.Contains(certKeyUsage(t, caPEM), "Certificate Sign") {
		t.Errorf("key usage = %q — a certificate generated as a CA without KeyUsageCertSign cannot sign anything",
			certKeyUsage(t, caPEM))
	}

	// Store the CA, issue a leaf against it, verify the chain the way a TLS
	// client would — including the hostname, which is what a SAN exists for.
	e.mustRun("set", "/prod/tls/ca", "--field", "cert="+caCert, "--field", "key="+caKey)
	e.mustRun("certgen", "--cn", "api.example.com", "--dns", "api.example.com",
		"--ca-path", "/prod/tls/ca", "--store", "/prod/tls/leaf")
	assertChainVerifies(t, caPEM, mustGet(t, e, "get", "/prod/tls/leaf", "--field", "cert"))
}

// Rotating a CA-signed leaf must re-sign with the same CA. Self-signing a new
// certificate would look like a successful rotation while producing something
// that chains to nothing.
func TestRotateCASignedLeaf(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	dir := t.TempDir()
	caCert, caKey := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca.key")
	e.mustRun("certgen", "--cn", "Coffer Test CA", "--days", "3650",
		"--out-cert", caCert, "--out-key", caKey)
	e.mustRun("set", "/prod/tls/ca", "--field", "cert="+caCert, "--field", "key="+caKey)

	e.mustRun("certgen", "--cn", "api.example.com", "--dns", "api.example.com",
		"--ca-path", "/prod/tls/ca", "--store", "/prod/tls/leaf")
	first := mustGet(t, e, "get", "/prod/tls/leaf", "--field", "cert")

	// Without the CA, refuse and name both ways of supplying it.
	code, _, stderr := e.run("rotate", "/prod/tls/leaf")
	if code != 2 {
		t.Errorf("rotating a CA-signed leaf with no CA = exit %d, want 2", code)
	}
	if !strings.Contains(stderr, "--ca-path") || !strings.Contains(stderr, "--ca-cert") {
		t.Errorf("stderr = %q, want it to name both ways of supplying the CA", stderr)
	}
	if got := mustGet(t, e, "get", "/prod/tls/leaf", "--field", "cert"); got != first {
		t.Error("the refused rotation changed the certificate")
	}

	// With the CA, the chain still verifies and the issuer is unchanged.
	e.mustRun("rotate", "/prod/tls/leaf", "--force", "--ca-path", "/prod/tls/ca")
	second := mustGet(t, e, "get", "/prod/tls/leaf", "--field", "cert")
	if second == first {
		t.Error("the rotation did not change the certificate")
	}
	assertChainVerifies(t, readFile(t, caCert), second)
	if issuer := parseCert(t, second).Issuer.String(); !strings.Contains(issuer, "Coffer Test CA") {
		t.Errorf("issuer = %q, want the CA that signed the original", issuer)
	}
}

func TestRotateCertificateWritesFiles(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)
	e.mustRun("certgen", "--cn", "api.example.com", "--dns", "api.example.com", "--store", "/prod/tls/api")

	dir := t.TempDir()
	certOut, keyOut := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	e.mustRun("rotate", "/prod/tls/api", "--force", "--out-cert", certOut, "--out-key", keyOut)

	if !strings.Contains(readFile(t, certOut), "BEGIN CERTIFICATE") {
		t.Error("--out-cert did not get a certificate")
	}
	if !strings.Contains(readFile(t, keyOut), "PRIVATE KEY") {
		t.Error("--out-key did not get a private key")
	}
	// 0600, and the re-chmod matters: os.WriteFile only applies the mode on
	// creation, so a file that already existed as 0644 would keep it while now
	// holding a private key.
	if info, err := os.Stat(keyOut); err == nil && info.Mode().Perm() != 0o600 {
		t.Errorf("the written key is mode %o, want 600", info.Mode().Perm())
	}
	// The file must match what was stored, or an operator installs one
	// certificate and believes another is the live one.
	stored := mustGet(t, e, "get", "/prod/tls/api", "--field", "cert")
	if strings.TrimSpace(stored) != strings.TrimSpace(readFile(t, certOut)) {
		t.Error("the file written by --out-cert is not the certificate that was stored")
	}
}

func TestRotateRefusesTheWrongKind(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	// A bare password is not a certificate.
	e.mustRun("passgen", "--store", "/tokens/api")
	if code, _, _ := e.run("rotate", "/tokens/api", "--kind", "cert"); code != 2 {
		t.Error("rotating a bare password as a certificate should be a usage error")
	}

	// A certificate bundle asked to rotate as a password has no password in
	// it, and writing one would destroy the certificate.
	e.mustRun("certgen", "--cn", "api.example.com", "--store", "/prod/tls/api")
	if code, _, _ := e.run("rotate", "/prod/tls/api", "--kind", "password"); code != 2 {
		t.Error("rotating a certificate bundle as a password should be a usage error")
	}
	if got := mustGet(t, e, "get", "/prod/tls/api", "--field", "cert"); !strings.Contains(got, "BEGIN CERTIFICATE") {
		t.Error("the refused rotation destroyed the certificate")
	}
}

// A bundle with neither a password nor a certificate: rotation has nothing to
// do, and guessing would destroy whatever it is.
func TestRotateBundleWithNothingToRotate(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	value, err := encodeBundle(map[string]string{"tenant": "acme", "region": "eu"})
	if err != nil {
		t.Fatal(err)
	}
	e.mustRun("set", "/prod/config", "--value", value)

	code, _, stderr := e.run("rotate", "/prod/config", "--kind", "password")
	if code != 2 {
		t.Fatalf("rotating a bundle with no password = exit %d, want 2", code)
	}
	if !strings.Contains(stderr, "tenant") {
		t.Errorf("stderr = %q, want it to name the fields that ARE there", stderr)
	}
	if got := strings.TrimSpace(mustGet(t, e, "get", "/prod/config", "--field", "tenant")); got != "acme" {
		t.Errorf("tenant = %q, want acme — the refused rotation changed the value", got)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// mustGet runs a command and fails the test if it did not exit 0. Most of the
// assertions here read a value back and compare it, and going through `get`
// means the comparison is against what an operator would actually see.
func mustGet(t *testing.T, e *env, args ...string) string {
	t.Helper()
	stdout, _ := e.mustRun(args...)
	return stdout
}

// storedValue is mustGet --raw without the decoration, for assertions about a
// value's SHAPE — where a trailing newline would change the answer.
func storedValue(t *testing.T, e *env, path string) string {
	t.Helper()
	return strings.TrimSpace(mustGet(t, e, "get", path, "--raw"))
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func parseCert(t *testing.T, certPEM string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil {
		t.Fatalf("not a PEM certificate: %.40q", certPEM)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// certSANs renders the SANs the way `openssl x509 -ext subjectAltName` does, so
// the assertions read as claims about the certificate rather than as index
// arithmetic over parsed name fields.
func certSANs(t *testing.T, certPEM string) string {
	t.Helper()
	cert := parseCert(t, certPEM)
	var parts []string
	for _, d := range cert.DNSNames {
		parts = append(parts, "DNS:"+d)
	}
	for _, ip := range cert.IPAddresses {
		parts = append(parts, "IPAddress:"+ip.String())
	}
	return strings.Join(parts, " ")
}

func certSubject(t *testing.T, certPEM string) string {
	t.Helper()
	return parseCert(t, certPEM).Subject.String()
}

// certKeyUsage renders the KeyUsage extension the way a certificate viewer
// spells it.
func certKeyUsage(t *testing.T, certPEM string) string {
	t.Helper()
	cert := parseCert(t, certPEM)
	var names []string
	for _, u := range []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "Digital Signature"},
		{x509.KeyUsageKeyEncipherment, "Key Encipherment"},
		{x509.KeyUsageCertSign, "Certificate Sign"},
		{x509.KeyUsageCRLSign, "CRL Sign"},
	} {
		if cert.KeyUsage&u.bit != 0 {
			names = append(names, u.name)
		}
	}
	return strings.Join(names, ", ")
}

// assertChainVerifies checks a certificate against a CA the way a TLS client
// would, including the hostname — a chain that verifies but does not match the
// name is exactly the failure a SAN list exists to prevent.
func assertChainVerifies(t *testing.T, caPEM, leafPEM string) {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(caPEM)) {
		t.Fatal("the CA certificate is not usable as a root")
	}
	leaf := parseCert(t, leafPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     roots,
		DNSName:   leaf.Subject.CommonName,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Errorf("the certificate does not verify against its CA: %v", err)
	}
}
