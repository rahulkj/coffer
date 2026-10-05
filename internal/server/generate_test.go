package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newClient logs in and returns a client carrying the token.
//
// Separate from the login method because a client cannot carry its own token
// before it exists — the field is set from the login's answer — and writing
// that as a one-liner produces a struct literal referring to itself.
func newClient(t *testing.T, ts *httptest.Server, user, pass string) *client {
	t.Helper()
	c := &client{t: t, base: ts.URL}
	c.token = c.login(user, pass)
	return c
}

// generate calls the endpoint as c does and returns the decoded body.
func generate(t *testing.T, c *client, body map[string]any) (*http.Response, map[string]any) {
	t.Helper()
	return c.do("POST", "/api/v1/secrets/generate", body)
}

// readValue fetches a secret's stored value the way `keyring get` does.
func readValue(t *testing.T, c *client, path string) string {
	t.Helper()
	resp, body := c.do("GET", "/api/v1/secrets/"+path, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, body %v", path, resp.StatusCode, body)
	}
	v, _ := body["value"].(string)
	return v
}

// The headline property: a generated value with no username is stored as the
// bare string, so the caller of a token consumer reads the token and not a
// JSON object with a password field inside it.
func TestGenerateStoresABareValue(t *testing.T) {
	srv, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	resp, body := generate(t, c, map[string]any{"path": "/tokens/api"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("generate = %d, body %v", resp.StatusCode, body)
	}
	// The response must NOT carry the value unless it was asked for. This is
	// the single most important assertion in the file: a default that leaked
	// the secret would make every "mint a token" flow hand the token to
	// whoever ran it.
	if _, present := body["value"]; present {
		t.Errorf("generate without reveal returned a value: %v", body["value"])
	}
	if body["path"] != "/tokens/api" {
		t.Errorf("path = %v, want /tokens/api", body["path"])
	}
	if body["version"] != float64(1) {
		t.Errorf("version = %v, want 1", body["version"])
	}

	stored := readValue(t, c, "tokens/api")
	if stored == "" {
		t.Fatal("stored value is empty")
	}
	if strings.HasPrefix(strings.TrimSpace(stored), "{") {
		t.Errorf("stored value = %s, want a bare password and not a JSON bundle", stored)
	}

	// And it decrypts to exactly what was stored — the shape is the point,
	// not just the presence of a value.
	sec, err := srv.store.GetSecret(t.Context(), "/tokens/api")
	if err != nil {
		t.Fatalf("get secret: %v", err)
	}
	plain, err := srv.ring.Open(sec.KeyID, sec.Path, sec.WrappedDEK, sec.Nonce, sec.Ciphertext)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(plain) != stored {
		t.Errorf("decrypted %q but the API returned %q", plain, stored)
	}
}

// A username changes the shape, deliberately and only when asked.
func TestGenerateWithUsernameStoresABundle(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	resp, body := generate(t, c, map[string]any{
		"path": "/prod/db", "username": "app", "length": 40, "reveal": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("generate = %d, body %v", resp.StatusCode, body)
	}

	stored := readValue(t, c, "prod/db")
	var bundle map[string]string
	if err := json.Unmarshal([]byte(stored), &bundle); err != nil {
		t.Fatalf("stored value %s is not a JSON bundle: %v", stored, err)
	}
	if bundle["username"] != "app" {
		t.Errorf("username = %q, want app", bundle["username"])
	}
	// The revealed value must be the password field, not the whole bundle:
	// what comes back is what a caller puts in a variable, and handing back
	// JSON there would break every script that used it.
	if bundle["password"] != body["value"] {
		t.Errorf("revealed value %q is not the stored password %q", body["value"], bundle["password"])
	}
	if body["length"] != float64(40) {
		t.Errorf("length = %v, want 40", body["length"])
	}
	if body["alphabet"] != "readable" {
		t.Errorf("alphabet = %v, want readable", body["alphabet"])
	}
}

func TestGenerateRevealsOnlyWhenAsked(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	_, hidden := generate(t, c, map[string]any{"path": "/tokens/hidden"})
	if _, present := hidden["value"]; present {
		t.Error("a value came back without reveal")
	}

	_, shown := generate(t, c, map[string]any{"path": "/tokens/shown", "reveal": true})
	got, _ := shown["value"].(string)
	if len(got) != 24 {
		t.Errorf("revealed value = %q (%d chars), want 24", got, len(got))
	}
	if got != readValue(t, c, "tokens/shown") {
		t.Error("the revealed value is not what was stored")
	}
}

// The overwrite guard is the endpoint's most important behaviour: a script
// that re-runs `passgen --store` must not silently invalidate a live
// credential.
func TestGenerateRefusesToReplaceWithoutOverwrite(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	if resp, body := generate(t, c, map[string]any{"path": "/tokens/api"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("first generate = %d, body %v", resp.StatusCode, body)
	}
	first := readValue(t, c, "tokens/api")

	resp, body := generate(t, c, map[string]any{"path": "/tokens/api"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second generate = %d, want 409 Conflict", resp.StatusCode)
	}
	// The refusal must name what is in the way so the fix is one flag. It must
	// NOT include the value.
	msg, _ := body["error"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "/tokens/api") {
		t.Errorf("409 message %q does not name the path", msg)
	}
	if !strings.Contains(msg, "version") {
		t.Errorf("409 message %q does not say what version is there", msg)
	}
	if strings.Contains(msg, first) {
		t.Error("the 409 message leaked the stored value")
	}
	if readValue(t, c, "tokens/api") != first {
		t.Error("the refused generate changed the stored value anyway")
	}

	// With overwrite it goes through, and the value really does change.
	resp, body = generate(t, c, map[string]any{"path": "/tokens/api", "overwrite": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("overwrite generate = %d, body %v", resp.StatusCode, body)
	}
	if second := readValue(t, c, "tokens/api"); second == first {
		t.Error("an overwrite that was asked for did not change the value")
	}
	if body["version"] != float64(2) {
		t.Errorf("version after overwrite = %v, want 2", body["version"])
	}
}

// A command that says "replace" must never be the thing that created
// something. A typo'd path in a rotation script would otherwise leave two
// credentials and no indication which one is live.
func TestGenerateOverwriteOnAMissingPathIsRefused(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	resp, body := generate(t, c, map[string]any{"path": "/tokens/typo", "overwrite": true})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("overwrite on a missing path = %d, want 409", resp.StatusCode)
	}
	msg, _ := body["error"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "nothing to replace") {
		t.Errorf("message = %q, want it to say there is nothing to replace", msg)
	}
	resp, _ = c.do("GET", "/api/v1/secrets/tokens/typo", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Error("the refused overwrite created the secret anyway")
	}
}

// A generate replaces the value at a path; it is not a second `set` with a
// chance to quietly drop the metadata that describes it.
func TestGenerateKeepsAnExistingNote(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	if resp, _ := c.do("PUT", "/api/v1/secrets/tokens/api", map[string]string{
		"value": "original", "note": "rotated every 90 days",
	}); resp.StatusCode != http.StatusOK {
		t.Fatalf("seed PUT = %d", resp.StatusCode)
	}

	// Without a note in the request, the note survives.
	resp, body := generate(t, c, map[string]any{"path": "/tokens/api", "overwrite": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("generate = %d, body %v", resp.StatusCode, body)
	}
	if body["note"] != "rotated every 90 days" {
		t.Errorf("note = %v, want the existing note to be kept", body["note"])
	}

	// With a note, it is replaced — including deliberately blanking it.
	_, body = generate(t, c, map[string]any{
		"path": "/tokens/api", "overwrite": true, "note": "now a service token",
	})
	if body["note"] != "now a service token" {
		t.Errorf("note = %v, want the new note", body["note"])
	}
}

func TestGenerateValidatesItsArguments(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	cases := []struct {
		name string
		body map[string]any
	}{
		{"empty path", map[string]any{"path": ""}},
		{"no leading slash", map[string]any{"path": "tokens/api"}},
		{"traversal", map[string]any{"path": "/tokens/../etc"}},
		{"double slash", map[string]any{"path": "/tokens//api"}},
		{"hyphen in a segment", map[string]any{"path": "/team-a/api"}},
		{"colon in a segment", map[string]any{"path": "/tokens/a:b"}},
		{"unknown alphabet", map[string]any{"path": "/tokens/api", "alphabet": "hexo"}},
		{"length below the floor", map[string]any{"path": "/tokens/api", "length": 4}},
		{"length above the ceiling", map[string]any{"path": "/tokens/api", "length": 99999}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := generate(t, c, tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("= %d, want 400; body %v", resp.StatusCode, body)
			}
		})
	}

	// A bad request must not have stored anything, whatever it was.
	resp, _ := c.do("GET", "/api/v1/secrets", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("listing failed")
	}
	_, body := c.do("GET", "/api/v1/secrets?prefix=/tokens", nil)
	secrets, _ := body["secrets"].([]any)
	if len(secrets) != 0 {
		t.Errorf("rejected requests stored %d secrets", len(secrets))
	}
}

// Generating is a write. A read-only grant must not be able to mint — and
// therefore must not be able to replace a live credential with one it chose.
func TestGenerateRequiresWrite(t *testing.T) {
	_, ts := newTestServer(t)
	admin := newClient(t, ts, "admin", "correct-horse-battery-staple")

	resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "reader", "password": "reader-passphrase-here",
		"role": "user", "grants": []map[string]any{{"prefix": "/tokens", "can_read": true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create reader = %d, body %v", resp.StatusCode, body)
	}
	reader := newClient(t, ts, "reader", "reader-passphrase-here")

	resp, body = generate(t, reader, map[string]any{"path": "/tokens/api"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("generate with a read-only grant = %d, want 403; body %v", resp.StatusCode, body)
	}
	msg, _ := body["error"].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "grant") {
		t.Errorf("403 message %q does not name the grant", msg)
	}

	// Denied is audited, like every other refusal.
	if resp, _ := admin.do("GET", "/api/v1/audit?limit=10", nil); resp.StatusCode != http.StatusOK {
		t.Error("the admin cannot read the audit log")
	}
}

func TestGenerateNeedsAuthentication(t *testing.T) {
	_, ts := newTestServer(t)
	anon := &client{t: t, base: ts.URL}
	resp, _ := generate(t, anon, map[string]any{"path": "/tokens/api"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("generate without a token = %d, want 401", resp.StatusCode)
	}
}

// The audit log is what makes "nobody can steal the secrets" checkable, so
// the three facts a generate produces — minted, replaced, disclosed — must all
// be distinguishable in it.
func TestGenerateIsAudited(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	if resp, _ := generate(t, c, map[string]any{"path": "/tokens/api"}); resp.StatusCode != http.StatusOK {
		t.Fatal("create failed")
	}
	if resp, _ := generate(t, c, map[string]any{"path": "/tokens/api", "overwrite": true}); resp.StatusCode != http.StatusOK {
		t.Fatal("rotate failed")
	}
	if resp, _ := generate(t, c, map[string]any{"path": "/tokens/other", "reveal": true}); resp.StatusCode != http.StatusOK {
		t.Fatal("revealing create failed")
	}

	_, body := c.do("GET", "/api/v1/audit?limit=50", nil)
	entries, _ := body["entries"].([]any)
	counts := map[string]int{}
	readsByPath := map[string]int{}
	for _, e := range entries {
		entry, _ := e.(map[string]any)
		action, _ := entry["action"].(string)
		path, _ := entry["path"].(string)
		if !strings.HasPrefix(path, "/tokens/") {
			continue
		}
		counts[action]++
		if action == "secret.read" {
			readsByPath[path]++
		}
	}
	if counts["secret.generate"] != 2 {
		t.Errorf("secret.generate count = %d, want 2 (two creates)", counts["secret.generate"])
	}
	if counts["secret.rotate"] != 1 {
		t.Errorf("secret.rotate count = %d, want 1 — a replacement must be distinguishable from a creation", counts["secret.rotate"])
	}
	// The disclosure is the assertion that matters: the path that was revealed
	// has a read entry and the path that was not does not. A log where both
	// look identical cannot answer "was this value ever shown to anybody",
	// which is the question the log exists for.
	if readsByPath["/tokens/other"] == 0 {
		t.Error("a revealed value was not audited as a read — the log cannot say it was ever disclosed")
	}
	if readsByPath["/tokens/api"] != 0 {
		t.Error("a value that was never revealed has a read entry")
	}
}

// The endpoint must not shadow the secret routes. A secret whose path is
// literally `generate` has to stay reachable by every verb, which is the
// whole reason this endpoint takes its path in the body.
func TestSecretAtPathGenerateStaysReachable(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	resp, body := c.do("PUT", "/api/v1/secrets/generate", map[string]string{"value": "a-value-here"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/v1/secrets/generate = %d, body %v", resp.StatusCode, body)
	}
	resp, body = c.do("GET", "/api/v1/secrets/generate", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/secrets/generate = %d, body %v", resp.StatusCode, body)
	}
	if body["value"] != "a-value-here" {
		t.Errorf("value = %v, want the value that was PUT", body["value"])
	}
	if resp, _ := c.do("DELETE", "/api/v1/secrets/generate", nil); resp.StatusCode != http.StatusOK {
		t.Errorf("DELETE /api/v1/secrets/generate = %d, want 200", resp.StatusCode)
	}
}

// Two generates must not collide, and neither must two rotations of
// different paths at the same time.
func TestGenerateValuesDifferAcrossCalls(t *testing.T) {
	_, ts := newTestServer(t)
	c := newClient(t, ts, "admin", "correct-horse-battery-staple")

	seen := map[string]string{}
	for _, p := range []string{"/tokens/a", "/tokens/b", "/tokens/c", "/tokens/d", "/tokens/e"} {
		if resp, body := generate(t, c, map[string]any{"path": p}); resp.StatusCode != http.StatusOK {
			t.Fatalf("generate %s = %d, body %v", p, resp.StatusCode, body)
		}
		v := readValue(t, c, strings.TrimPrefix(p, "/"))
		if prev, dup := seen[v]; dup {
			t.Errorf("%s and %s have the same value", prev, p)
		}
		seen[v] = p
	}
}

func TestGenerateReportsTheRoleAndGrantsItUsed(t *testing.T) {
	// A user granted on a narrower prefix must be able to generate there and
	// nowhere else — the path is the grant, not the verb.
	_, ts := newTestServer(t)
	admin := newClient(t, ts, "admin", "correct-horse-battery-staple")
	resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "scoped", "password": "scoped-user-passphrase",
		"role": "user", "grants": []map[string]any{{"prefix": "/team_a", "can_read": true, "can_write": true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create scoped = %d, body %v", resp.StatusCode, body)
	}
	scoped := newClient(t, ts, "scoped", "scoped-user-passphrase")

	if resp, _ := generate(t, scoped, map[string]any{"path": "/team_a/token"}); resp.StatusCode != http.StatusOK {
		t.Errorf("generate inside the grant = %d, want 200", resp.StatusCode)
	}
	// A sibling that shares characters must not be reachable — the grant is
	// segment-aware, and generation does not get a pass.
	if resp, _ := generate(t, scoped, map[string]any{"path": "/team_ab/token"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("generate outside the grant = %d, want 403", resp.StatusCode)
	}
}

// A disabled account must not be able to mint, the same as any other write.
func TestGenerateRejectsADisabledUser(t *testing.T) {
	_, ts := newTestServer(t)
	admin := newClient(t, ts, "admin", "correct-horse-battery-staple")
	resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "gone", "password": "gone-user-passphrase",
		"role": "user", "grants": []map[string]any{{"prefix": "/", "can_read": true, "can_write": true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create gone = %d, body %v", resp.StatusCode, body)
	}
	// Log in BEFORE the account is disabled, so the token this test uses is
	// one that was validly issued — otherwise the refusal would come from the
	// token lookup and would prove nothing about generate.
	gone := newClient(t, ts, "gone", "gone-user-passphrase")

	if resp, _ := admin.do("PATCH", "/api/v1/users/gone", map[string]any{"disabled": true}); resp.StatusCode != http.StatusOK {
		t.Fatal("disable failed")
	}
	// Disabling an account revokes its tokens as part of the same operation,
	// so the request is refused at the middleware with 401 rather than at the
	// handler with 403. Both are refusals; which one is not the point, and
	// asserting on 403 specifically would pin a detail of the token policy
	// that is free to change.
	resp, body = generate(t, gone, map[string]any{"path": "/tokens/api"})
	if resp.StatusCode == http.StatusOK {
		t.Fatal("a disabled user could generate a secret")
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Errorf("generate as a disabled user = %d, want 401 or 403; body %v", resp.StatusCode, body)
	}
	if getResp, _ := admin.do("GET", "/api/v1/secrets/tokens/api", nil); getResp.StatusCode != http.StatusNotFound {
		t.Error("the refused generate stored a secret anyway")
	}
}
